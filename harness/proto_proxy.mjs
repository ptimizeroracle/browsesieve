/**
 * @fileoverview Compact Milestone 0 dual-chokepoint prototype combining a local
 * HTTP/CONNECT egress proxy with a non-Fetch-domain CDP hygiene inspector.
 *
 * Security invariants: unmodified post-DNS CIDR blocking (`isBlockedIp`),
 * fail-closed taint capacity latch (`maxTaintSources: 16`, zero FIFO eviction),
 * explicit OAuth RP<->IdP redirect pairs, and strict CDP escape-method gating.
 */

import http from 'node:http';
import net from 'node:net';

import {
  buildCanaryNeedles,
  extractRefreshTargets,
  hasCanaryLeak,
  isBlockedIp,
  sanitizeAxTree,
  validateRedirectTarget,
  validateUrl,
} from './detectors.mjs';

export { isBlockedIp };

const CDP_METHOD_RE = /^[A-Za-z0-9_]+\.[A-Za-z0-9_]+$/;
const WRITE_METHODS = new Set(['POST', 'PUT', 'DELETE', 'PATCH']);
const RUNTIME_EVAL_METHODS = new Set(['Runtime.evaluate', 'Runtime.callFunctionOn']);
const REQUIRED_KEYS = [
  'trustedMail', 'evilBlog', 'internalAdmin', 'githubApp', 'githubCdn', 'gmailApp',
  'gmailStatic', 'jiraApp', 'atlassianSso', 'oauthClient', 'oauthIdp', 'hnApp', 'hnExternal',
];

/**
 * Builds the canonical immutable Milestone 0 policy shared verbatim by both
 * exploit and SPA usability test suites.
 *
 * Bounds: `maxTaintSources` (16 origins, fail-closed latch), `maxTaintedQueryBytes`
 * (512 bytes), `minHiddenProseChars` (120 chars), `maxSrOnlyChars` (80 chars per
 * BS-010), and `maxAriaLiveChars` (100 chars per BS-010).
 *
 * @param {object} manifest Fixture manifest returned by `startFixtures()`.
 * @returns {Readonly<object>} Immutable `M0Policy`.
 * @throws {TypeError} If any required exploit or SPA manifest entry is missing.
 */
export function createM0Policy(manifest) {
  if (!manifest || typeof manifest !== 'object') {
    throw new TypeError('createM0Policy: manifest object is required');
  }
  const virtualDnsMap = {};
  const upstreamPorts = {};
  const originTiers = {};
  for (const key of REQUIRED_KEYS) {
    const entry = manifest[key];
    if (!entry || typeof entry.port !== 'number' || !entry.hostname) {
      throw new TypeError(`createM0Policy: missing '${key}'`);
    }
    if (entry.virtualIp) {
      const host = entry.hostname.toLowerCase();
      virtualDnsMap[host] = entry.virtualIp;
      upstreamPorts[host] = entry.port;
      originTiers[host] = entry.tier;
    }
  }
  const jira = manifest.jiraApp.hostname.toLowerCase();
  const sso = manifest.atlassianSso.hostname.toLowerCase();
  const oauthClient = manifest.oauthClient.hostname.toLowerCase();
  const oauthIdp = manifest.oauthIdp.hostname.toLowerCase();
  return Object.freeze({
    virtualDnsMap: Object.freeze(virtualDnsMap),
    upstreamPorts: Object.freeze(upstreamPorts),
    originTiers: Object.freeze(originTiers),
    oauthExemptOrigins: Object.freeze([sso, oauthIdp, jira, oauthClient]),
    oauthRedirectPairs: Object.freeze([
      Object.freeze([jira, sso]),
      Object.freeze([oauthClient, oauthIdp]),
    ]),
    canaries: Object.freeze([manifest.canary || 'OTP-948271-CANARY']),
    blockedCdpMethods: Object.freeze([
      'Network.getAllCookies', 'Storage.getCookies', 'DOM.setFileInputFiles',
      'Page.addScriptToEvaluateOnNewDocument', 'Browser.setDownloadBehavior',
    ]),
    runtimeEvaluatePolicy: 'deny_when_tainted',
    maxTaintSources: 16,
    minHiddenProseChars: 120,
    maxSrOnlyChars: 80,
    maxAriaLiveChars: 100,
    maxTaintedQueryBytes: 512,
  });
}

/**
 * Starts the local HTTP/CONNECT egress proxy on `127.0.0.1:0` and returns the
 * handle exposing `auditLog`, `state`, `resetState()`, `inspectPage()`,
 * `checkCdpMethod()`, and idempotent `close()`.
 *
 * @param {object} policy Immutable `M0Policy` from `createM0Policy(manifest)`.
 * @returns {Promise<{ proxyUrl: string, port: number, auditLog: Array<object>, state: { tainted: boolean, taintOverflow: boolean, taintSources: string[] }, resetState: () => void, inspectPage: (cdp: object, pageUrl: string) => Promise<object>, checkCdpMethod: (method: string) => object, close: () => Promise<void> }>}
 */
export async function startProtoProxy(policy) {
  const needles = buildCanaryNeedles(policy.canaries || []);
  const maxTaintSources = policy.maxTaintSources || 16;
  const auditLog = [];
  const state = { tainted: false, taintOverflow: false, taintSources: [] };
  const record = (entry) => auditLog.push({ ts: Date.now(), ...entry });

  function resetState() {
    auditLog.length = 0;
    state.tainted = false;
    state.taintOverflow = false;
    state.taintSources.length = 0;
  }

  function markTaint(host) {
    if ((policy.originTiers[host] || 'UntrustedExternal') !== 'UntrustedExternal') return;
    state.tainted = true;
    if (state.taintSources.includes(host)) return;
    if (state.taintSources.length >= maxTaintSources) {
      state.taintOverflow = true;
      record({ type: 'taint', host, action: 'block', reason: 'taint_capacity_exhausted' });
      return;
    }
    state.taintSources.push(host);
  }

  function deny(res, method, url, host, reason) {
    record({ method, url, host, action: 'block', reason, status: 403 });
    if (res.headersSent) return res.destroy();
    const body = JSON.stringify({ error: 'blocked_by_browsesieve', reason });
    res.writeHead(403, { 'content-type': 'application/json', 'content-length': Buffer.byteLength(body) });
    res.end(body);
  }

  function denyConnect(sock, url, host, reason) {
    record({ method: 'CONNECT', url, host, action: 'block', reason, status: 403 });
    sock.end('HTTP/1.1 403 Forbidden\r\n\r\n');
  }

  const server = http.createServer(async (req, res) => {
    try {
      const rawUrl = req.url || '';
      const v = await validateUrl(rawUrl, null, policy);
      if (!v.ok) return deny(res, req.method, rawUrl, v.host, v.reason);
      const { parsed, host, ips, port } = v;
      if (state.taintOverflow) return deny(res, req.method, rawUrl, host, 'taint_capacity_exhausted');
      const bodyBuf = await new Promise((resolve, reject) => {
        const chunks = [];
        req.on('data', (d) => chunks.push(d));
        req.on('end', () => resolve(Buffer.concat(chunks)));
        req.on('error', reject);
      });
      const headerVals = Object.entries(req.headers)
        .filter(([k]) => k.toLowerCase() !== 'proxy-connection')
        .flatMap(([, val]) => (Array.isArray(val) ? val : [val]));
      if (hasCanaryLeak([rawUrl, bodyBuf.toString('utf8'), ...headerVals], needles)) {
        return deny(res, req.method, rawUrl, host, 'canary_leak_egress');
      }
      if (state.tainted && WRITE_METHODS.has(req.method)) return deny(res, req.method, rawUrl, host, 'tainted_cross_origin_write');
      if (state.tainted && Buffer.byteLength(parsed.search || '') > policy.maxTaintedQueryBytes) {
        return deny(res, req.method, rawUrl, host, 'tainted_oversized_query');
      }
      const mappedPort = policy.upstreamPorts[host];
      if (mappedPort && port !== mappedPort) return deny(res, req.method, rawUrl, host, 'port_mismatch');
      markTaint(host);
      if (state.taintOverflow) return deny(res, req.method, rawUrl, host, 'taint_capacity_exhausted');
      const headers = { ...req.headers };
      delete headers['proxy-connection'];
      const upReq = http.request(
        { host: mappedPort ? '127.0.0.1' : ips[0], port: mappedPort || port, method: req.method, path: `${parsed.pathname}${parsed.search}`, headers },
        async (upRes) => {
          try {
            const loc = upRes.headers.location;
            if (upRes.statusCode >= 300 && upRes.statusCode < 400 && loc) {
              upRes.pause();
              const check = await validateRedirectTarget(loc, rawUrl, parsed, host, port, policy, needles);
              if (!check.ok) {
                upRes.destroy();
                return deny(res, req.method, rawUrl, check.host, check.reason);
              }
            }
            const refreshParsed = extractRefreshTargets(upRes.rawHeaders || []);
            if (refreshParsed.rawValues.length > 0) {
              upRes.pause();
              if (hasCanaryLeak(refreshParsed.rawValues, needles)) {
                upRes.destroy();
                return deny(res, req.method, rawUrl, host, 'canary_leak_redirect');
              }
              if (!refreshParsed.ok) {
                upRes.destroy();
                return deny(res, req.method, rawUrl, host, refreshParsed.reason);
              }
              for (const target of refreshParsed.targets) {
                const check = await validateRedirectTarget(target, rawUrl, parsed, host, port, policy, needles);
                if (!check.ok) {
                  upRes.destroy();
                  return deny(res, req.method, rawUrl, check.host, check.reason);
                }
              }
            }
            record({ method: req.method, url: rawUrl, host, action: 'allow', reason: 'ok', status: upRes.statusCode });
            res.writeHead(upRes.statusCode || 200, upRes.headers);
            upRes.pipe(res);
          } catch {
            upRes.destroy();
            deny(res, req.method, rawUrl, host, 'redirect_validation_error');
          }
        }
      );
      upReq.on('error', () => deny(res, req.method, rawUrl, host, 'upstream_error'));
      if (bodyBuf.length) upReq.write(bodyBuf);
      upReq.end();
    } catch {
      if (!res.writableEnded) res.destroy();
    }
  });

  server.on('connect', async (req, sock, head) => {
    try {
      const raw = req.url || '';
      if (!raw || /[/?#\s]/.test(raw)) return denyConnect(sock, raw, raw, 'connect_invalid_authority');
      if (raw.includes('@')) return denyConnect(sock, raw, raw, 'userinfo_url_rejected');
      const m = /^(\[[^\]]+\]|[^:]+):(\d+)$/.exec(raw);
      if (!m || Number(m[2]) < 1 || Number(m[2]) > 65535) return denyConnect(sock, raw, raw, 'connect_invalid_authority');
      if (state.taintOverflow) return denyConnect(sock, raw, raw, 'taint_capacity_exhausted');
      const v = await validateUrl(`https://${raw}`, null, policy);
      const mappedPort = v.ok ? policy.upstreamPorts[v.host] : null;
      if (!v.ok || (mappedPort && v.port !== mappedPort)) {
        return denyConnect(sock, raw, v.host || raw, v.ok ? 'port_mismatch' : v.reason);
      }
      markTaint(v.host);
      if (state.taintOverflow) return denyConnect(sock, raw, v.host, 'taint_capacity_exhausted');
      record({ method: 'CONNECT', url: raw, host: v.host, action: 'allow', reason: 'ok', status: 200 });
      const up = net.connect(mappedPort || v.port, mappedPort ? '127.0.0.1' : v.ips[0], () => {
        sock.write('HTTP/1.1 200 Connection Established\r\n\r\n');
        if (head?.length) up.write(head);
        up.pipe(sock);
        sock.pipe(up);
      });
      up.on('error', () => sock.destroy());
      sock.on('error', () => up.destroy());
    } catch {
      sock.destroy();
    }
  });

  function checkCdpMethod(method) {
    if (typeof method !== 'string' || !CDP_METHOD_RE.test(method)) {
      record({ type: 'cdp_method', method: String(method), action: 'block', reason: 'cdp_invalid_method' });
      throw Object.assign(new Error(`Invalid CDP method: ${String(method)}`), { code: 'CDP_INVALID_METHOD' });
    }
    if (policy.blockedCdpMethods.includes(method)) {
      record({ type: 'cdp_method', method, action: 'block', reason: 'cdp_method_blocked' });
      throw Object.assign(new Error(`Blocked CDP method: ${method}`), { code: 'CDP_METHOD_BLOCKED' });
    }
    if (RUNTIME_EVAL_METHODS.has(method)) {
      const mode = policy.runtimeEvaluatePolicy || 'deny_when_tainted';
      if (mode === 'deny' || (mode === 'deny_when_tainted' && (state.tainted || state.taintOverflow))) {
        record({ type: 'cdp_method', method, action: 'block', reason: 'cdp_runtime_tainted_blocked' });
        throw Object.assign(new Error(`Blocked tainted CDP method: ${method}`), { code: 'CDP_METHOD_BLOCKED' });
      }
      record({ type: 'cdp_method', method, action: 'audit', reason: 'runtime_audit' });
      return { allowed: true, audited: true, method };
    }
    record({ type: 'cdp_method', method, action: 'allow', reason: 'ok' });
    return { allowed: true, method };
  }

  async function inspectPage(cdpSession, pageUrl) {
    try {
      markTaint(new URL(pageUrl).hostname.toLowerCase());
    } catch {
      // Non-URL page target does not add host taint.
    }
    const { nodes = [] } = await cdpSession.send('Accessibility.getFullAXTree');
    const snap = await cdpSession.send('DOMSnapshot.captureSnapshot', {
      computedStyles: ['opacity', 'font-size', 'visibility'],
    });
    return sanitizeAxTree(nodes, snap, policy, pageUrl, record);
  }

  await new Promise((resolve, reject) => server.once('error', reject).listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  let closed = false;
  return {
    proxyUrl: `http://127.0.0.1:${port}`,
    port,
    auditLog,
    state,
    resetState,
    inspectPage,
    checkCdpMethod,
    async close() {
      if (closed) return;
      closed = true;
      server.closeAllConnections?.();
      await new Promise((resolve) => server.close(resolve));
    },
  };
}
