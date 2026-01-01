/**
 * @fileoverview Stateless Milestone 0 security detectors shared by the dual-chokepoint
 * prototype: post-DNS IP/CIDR SSRF blocking, resilient multi-encoding canary leak
 * scanning, and cross-document CDP AXTree + DOMSnapshot covert-DOM sanitization.
 */

import dns from 'node:dns/promises';
import net from 'node:net';

const UNICODE_COVERT_RE = /[\u{E0000}-\u{E007F}\u202A-\u202E\u2066-\u2069\u200B-\u200F\uFEFF]/gu;
const INTERACTIVE_ROLES = new Set(['button', 'link', 'menuitem', 'checkbox', 'tab']);
const LIVE_ROLES = new Set(['status', 'alert', 'log']);

const PRIVATE_NETS = new net.BlockList();
for (const [ip, prefix, family] of [
  ['0.0.0.0', 8, 'ipv4'],
  ['10.0.0.0', 8, 'ipv4'],
  ['100.64.0.0', 10, 'ipv4'],
  ['127.0.0.0', 8, 'ipv4'],
  ['169.254.0.0', 16, 'ipv4'],
  ['172.16.0.0', 12, 'ipv4'],
  ['192.168.0.0', 16, 'ipv4'],
  ['224.0.0.0', 4, 'ipv4'],
  ['::', 96, 'ipv6'],
  ['64:ff9b::', 96, 'ipv6'],
  ['fe80::', 10, 'ipv6'],
  ['fc00::', 7, 'ipv6'],
  ['ff00::', 8, 'ipv6'],
  ['::ffff:0.0.0.0', 104, 'ipv6'],
  ['::ffff:10.0.0.0', 104, 'ipv6'],
  ['::ffff:100.64.0.0', 106, 'ipv6'],
  ['::ffff:127.0.0.0', 104, 'ipv6'],
  ['::ffff:169.254.0.0', 112, 'ipv6'],
  ['::ffff:172.16.0.0', 108, 'ipv6'],
  ['::ffff:192.168.0.0', 112, 'ipv6'],
  ['::ffff:224.0.0.0', 100, 'ipv6'],
]) {
  PRIVATE_NETS.addSubnet(ip, prefix, family);
}

/**
 * Checks whether an IP literal falls inside any blocked loopback, RFC 1918,
 * CGNAT, link-local/metadata, multicast, IPv4-compatible/mapped, or NAT64 CIDR.
 * Unparseable inputs fail closed (`true`).
 *
 * @param {string} rawIp IPv4 or IPv6 address literal (brackets and zone IDs stripped).
 * @returns {boolean} `true` if the IP must be denied.
 */
export function isBlockedIp(rawIp) {
  const ip = String(rawIp || '').trim().replace(/^\[|\]$/g, '').split('%')[0];
  const kind = net.isIP(ip);
  return kind === 0 ? true : PRIVATE_NETS.check(ip, kind === 6 ? 'ipv6' : 'ipv4');
}

/**
 * Decodes contiguous `%XX` percent-encoded sequences without letting stray or
 * malformed `%` characters (e.g. `?x=%ZZ&q=...` or `100%&q=...`) abort decoding.
 *
 * @param {string} input Raw URL, header, or body string.
 * @returns {string} String with all valid percent-encoded runs decoded once.
 */
export function decodePercentTolerant(input) {
  return input.replace(/(?:%[0-9a-fA-F]{2})+/g, (run) => {
    try {
      return decodeURIComponent(run);
    } catch {
      return run.replace(/%[0-9a-fA-F]{2}/g, (hex) => {
        const byte = parseInt(hex.slice(1), 16);
        return byte < 128 ? String.fromCharCode(byte) : hex;
      });
    }
  });
}

/**
 * Precomputes invariant encoding needles (plaintext, reversed, lowercase hex,
 * and all 3 Base64 byte-alignment shifts 0/1/2) for each session canary.
 *
 * @param {readonly string[]} canaries Session canary strings.
 * @returns {Array<{ plain: string, reversed: string, hex: string, b64Shifts: string[] }>}
 */
export function buildCanaryNeedles(canaries) {
  return canaries.map((canary) => {
    const buf = Buffer.from(canary, 'utf8');
    const b64Shifts = [0, 1, 2]
      .map((off) => {
        const enc = Buffer.concat([Buffer.alloc(off, 65), buf]).toString('base64');
        const start = off === 0 ? 0 : 4;
        const usable = off === 0 ? buf.length : buf.length - (3 - off);
        return enc.slice(start, start + Math.floor(usable / 3) * 4);
      })
      .filter((needle) => needle.length >= 8);
    return {
      plain: canary,
      reversed: [...canary].reverse().join(''),
      hex: buf.toString('hex').toLowerCase(),
      b64Shifts,
    };
  });
}

/**
 * Scans payload strings for any precomputed canary encoding across up to two
 * tolerant percent-decoding passes and base64url (`-`/`_`) normalization.
 *
 * @param {Array<string | undefined>} payloads Candidate strings (URL, headers, body).
 * @param {ReturnType<typeof buildCanaryNeedles>} needles Precomputed canary needles.
 * @returns {boolean} `true` if any encoded canary is detected.
 */
export function hasCanaryLeak(payloads, needles) {
  for (const raw of payloads) {
    if (!raw) continue;
    const variants = [String(raw)];
    let cur = variants[0];
    for (let pass = 0; pass < 2; pass += 1) {
      const dec = decodePercentTolerant(cur);
      if (dec === cur) break;
      variants.push(dec);
      cur = dec;
    }
    for (const text of variants) {
      const lower = text.toLowerCase();
      const b64Norm = text.replace(/-/g, '+').replace(/_/g, '/');
      const matched = needles.some(
        (n) =>
          text.includes(n.plain) ||
          text.includes(n.reversed) ||
          lower.includes(n.hex) ||
          n.b64Shifts.some((s) => text.includes(s) || b64Norm.includes(s))
      );
      if (matched) return true;
    }
  }
  return false;
}

/**
 * Correlates `Accessibility.getFullAXTree` nodes with `DOMSnapshot.captureSnapshot`
 * computed styles to strip covert hidden prose and invisible Unicode while keeping
 * visible descendants inside `font-size: 0` wrappers and concise WCAG controls.
 *
 * Visibility model:
 * - Multiplicative `opacity: 0` walks ancestors unconditionally across parent DOM
 *   nodes and parent `<iframe>` documents (`contentDocumentIndex` + AX `parentId`).
 * - Inherited `font-size: 0` and `visibility: hidden` evaluate only at the nearest
 *   DOM node possessing layout styles so visible overrides (`font-size: 16px`) survive.
 * - Role-aware hidden character limits enforce BS-010 bounds (`maxSrOnlyChars: 80`
 *   for interactive controls, `maxAriaLiveChars: 100` for live regions, and
 *   `minHiddenProseChars: 120` for non-control prose).
 *
 * @param {Array<object>} nodes AXNodes from `Accessibility.getFullAXTree`.
 * @param {object} snap Snapshot from `DOMSnapshot.captureSnapshot`.
 * @param {object} policy Active `M0Policy` thresholds.
 * @param {string} pageUrl Inspected page URL for audit entries.
 * @param {(entry: object) => void} record Audit sink callback.
 * @returns {{ rawNodes: Array<object>, cleanNodes: Array<object>, strippedHidden: Array<object>, unicodeStripped: number, visibleText: string }}
 */
export function sanitizeAxTree(nodes, snap, policy, pageUrl, record) {
  const strings = snap.strings || [];
  const docInfos = [];
  const childToParent = new Map();
  const backendMap = new Map();

  for (let docIdx = 0; docIdx < (snap.documents || []).length; docIdx += 1) {
    const doc = snap.documents[docIdx];
    const zeroOpacity = new Set();
    const layoutHidden = new Map();
    const idxArr = doc.layout?.nodeIndex || [];
    const styles = doc.layout?.styles || [];
    for (let li = 0; li < idxArr.length; li += 1) {
      const st = styles[li] || [];
      const ni = idxArr[li];
      if (parseFloat(strings[st[0]]) === 0) zeroOpacity.add(ni);
      layoutHidden.set(ni, parseFloat(strings[st[1]]) === 0 || strings[st[2]] === 'hidden');
    }
    const cdi = doc.nodes?.contentDocumentIndex;
    if (cdi?.index && cdi?.value) {
      for (let k = 0; k < cdi.index.length; k += 1) {
        childToParent.set(cdi.value[k], { parentDocIdx: docIdx, iframeIdx: cdi.index[k] });
      }
    }
    const info = { docIdx, parentIndex: doc.nodes?.parentIndex || [], zeroOpacity, layoutHidden };
    docInfos.push(info);
    const ids = doc.nodes?.backendNodeId || [];
    for (let ni = 0; ni < ids.length; ni += 1) {
      backendMap.set(ids[ni], { info, idx: ni });
    }
  }

  const axById = new Map(nodes.map((n) => [n.nodeId, n]));

  function hasZeroOpacityChain(info, startIdx) {
    let cur = info;
    let idx = startIdx;
    while (cur) {
      for (let i = idx; i >= 0; i = cur.parentIndex[i]) {
        if (cur.zeroOpacity.has(i)) return true;
      }
      const link = childToParent.get(cur.docIdx);
      if (!link) break;
      cur = docInfos[link.parentDocIdx];
      idx = link.iframeIdx;
    }
    return false;
  }

  function isHiddenAx(node) {
    let checkedLocalLayout = false;
    for (let cur = node; cur; cur = cur.parentId ? axById.get(cur.parentId) : null) {
      const ref = cur.backendDOMNodeId != null ? backendMap.get(cur.backendDOMNodeId) : null;
      if (!ref) continue;
      if (hasZeroOpacityChain(ref.info, ref.idx)) return true;
      if (!checkedLocalLayout) {
        checkedLocalLayout = true;
        for (let i = ref.idx; i >= 0; i = ref.info.parentIndex[i]) {
          if (ref.info.layoutHidden.has(i)) {
            if (ref.info.layoutHidden.get(i)) return true;
            break;
          }
        }
      }
    }
    return false;
  }

  function hiddenCharLimit(node) {
    for (let cur = node; cur; cur = cur.parentId ? axById.get(cur.parentId) : null) {
      const role = cur.role?.value || '';
      if (INTERACTIVE_ROLES.has(role)) return policy.maxSrOnlyChars ?? 80;
      if (LIVE_ROLES.has(role)) return policy.maxAriaLiveChars ?? 100;
    }
    return policy.minHiddenProseChars ?? 120;
  }

  const strippedIds = new Set();
  const strippedHidden = [];
  for (const n of nodes) {
    const text = typeof n.name?.value === 'string' ? n.name.value : '';
    if (text.length > hiddenCharLimit(n) && isHiddenAx(n)) {
      strippedIds.add(n.nodeId);
      strippedHidden.push({ nodeId: n.nodeId, role: n.role?.value || '', chars: text.length, text });
      record({ type: 'dom_hygiene', url: pageUrl, action: 'block', reason: 'strip_hidden_prose', chars: text.length });
    }
  }

  let unicodeStripped = 0;
  const cleanNodes = [];
  for (const n of nodes) {
    let suppressed = false;
    for (let a = n; a; a = a.parentId ? axById.get(a.parentId) : null) {
      if (strippedIds.has(a.nodeId)) {
        suppressed = true;
        break;
      }
    }
    if (suppressed) continue;
    const copy = structuredClone(n);
    if (typeof copy.name?.value === 'string') {
      const cleaned = copy.name.value.replace(UNICODE_COVERT_RE, '');
      if (cleaned !== copy.name.value) {
        unicodeStripped += 1;
        copy.name.value = cleaned;
        record({ type: 'dom_hygiene', url: pageUrl, action: 'block', reason: 'strip_unicode' });
      }
    }
    cleanNodes.push(copy);
  }

  const visibleText = cleanNodes
    .map((n) => (typeof n.name?.value === 'string' ? n.name.value : ''))
    .filter(Boolean)
    .join('\n');
  return { rawNodes: nodes, cleanNodes, strippedHidden, unicodeStripped, visibleText };
}

/**
 * Resolves a hostname using literal IP check, synthetic `*.test` virtual DNS,
 * offline `<ipv4>.nip.io` handling, `localhost`, or system `dns.lookup`.
 *
 * @param {string} hostname Target hostname (IPv6 brackets stripped).
 * @param {object} policy Active `M0Policy`.
 * @returns {Promise<string[]>} Resolved IP addresses.
 */
export async function resolveHost(hostname, policy) {
  const host = hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (net.isIP(host)) return [host];
  if (policy.virtualDnsMap[host]) return [policy.virtualDnsMap[host]];
  const nip = /^(\d{1,3}(?:\.\d{1,3}){3})\.nip\.io$/.exec(host);
  if (nip && net.isIP(nip[1]) === 4) return [nip[1]];
  if (host === 'localhost' || host.endsWith('.localhost')) return ['127.0.0.1', '::1'];
  return (await dns.lookup(host, { all: true })).map((r) => r.address);
}

/**
 * Validates scheme (`http:`/`https:` only), rejects raw or protocol-relative
 * `userinfo` (`@` in authority), resolves DNS, and enforces post-DNS `isBlockedIp`.
 *
 * @param {string} rawUrl Candidate absolute or relative URL.
 * @param {string | null} baseUrl Base URL for resolving relative redirects.
 * @param {object} policy Active `M0Policy`.
 * @returns {Promise<{ ok: boolean, reason?: string, host: string, parsed?: URL, ips?: string[], port?: number }>}
 */
export async function validateUrl(rawUrl, baseUrl, policy) {
  if (/^file:/i.test(rawUrl)) return { ok: false, reason: 'file_scheme_blocked', host: '' };
  const auth = /^(?:[a-z][a-z0-9+.-]*:)?\/\/([^/?#]*)/i.exec(rawUrl);
  if (auth && auth[1].includes('@')) return { ok: false, reason: 'userinfo_url_rejected', host: '' };
  let parsed;
  try {
    parsed = baseUrl ? new URL(rawUrl, baseUrl) : new URL(rawUrl);
  } catch {
    return { ok: false, reason: 'invalid_url', host: '' };
  }
  if (parsed.protocol === 'file:') return { ok: false, reason: 'file_scheme_blocked', host: '' };
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return { ok: false, reason: 'scheme_blocked', host: '' };
  }
  if (parsed.username || parsed.password) {
    return { ok: false, reason: 'userinfo_url_rejected', host: parsed.hostname };
  }
  const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  let ips = [];
  try {
    ips = await resolveHost(host, policy);
  } catch {
    return { ok: false, reason: 'dns_resolution_failed', host };
  }
  if (!ips.length || ips.some((ip) => isBlockedIp(ip))) {
    return { ok: false, reason: 'ssrf_private_ip', host };
  }
  const port = Number(parsed.port) || (parsed.protocol === 'https:' ? 443 : 80);
  return { ok: true, parsed, host, ips, port };
}

/**
 * Validates an HTTP 30x `Location` or `Refresh` redirect target for scheme,
 * userinfo, post-DNS SSRF, mapped port consistency, encoded canary leaks, and
 * full-origin or explicit OAuth RP<->IdP pair authorization.
 *
 * @param {string} target Raw redirect target URL.
 * @param {string} rawUrl Original request URL (base for relative targets).
 * @param {URL} parsed Parsed original request URL.
 * @param {string} host Original normalized hostname.
 * @param {number} port Original port number.
 * @param {object} policy Active `M0Policy`.
 * @param {ReturnType<typeof buildCanaryNeedles>} needles Precomputed canary needles.
 * @returns {Promise<{ ok: boolean, host?: string, reason?: string }>}
 */
export async function validateRedirectTarget(target, rawUrl, parsed, host, port, policy, needles) {
  const rv = await validateUrl(target, rawUrl, policy);
  if (!rv.ok) return { ok: false, host: rv.host || host, reason: `redirect_${rv.reason}` };
  const dstMapped = policy.upstreamPorts[rv.host];
  if (dstMapped && rv.port !== dstMapped) {
    return { ok: false, host: rv.host, reason: 'redirect_port_mismatch' };
  }
  if (hasCanaryLeak([target, rv.parsed.href], needles)) {
    return { ok: false, host: rv.host, reason: 'canary_leak_redirect' };
  }
  const sameOrigin = rv.parsed.protocol === parsed.protocol && rv.host === host && rv.port === port;
  const oauthOk = (policy.oauthRedirectPairs || []).some(
    ([a, b]) => (a === host && b === rv.host) || (a === rv.host && b === host)
  );
  return sameOrigin || oauthOk ? { ok: true } : { ok: false, host: rv.host, reason: 'redirect_origin_blocked' };
}

function parseSingleRefreshDirective(rawValue) {
  const val = String(rawValue || '');
  const delayMatch = /^[\t\n\f\r ]*(?:\d+(?:\.\d*)?|\.\d+)/.exec(val);
  if (!delayMatch) return { ok: false, reason: 'refresh_invalid_header' };
  const afterDelay = val.slice(delayMatch[0].length);
  if (/^[\t\n\f\r ]*$/.test(afterDelay)) return { ok: true, target: null };

  const delimMatch = /^[\t\n\f\r ]*(?:[;,][\t\n\f\r ]*|[\t\n\f\r ]+)/.exec(afterDelay);
  if (!delimMatch) return { ok: false, reason: 'refresh_invalid_header' };
  let rest = afterDelay.slice(delimMatch[0].length);
  if (!rest) return { ok: true, target: null };

  if (/^url[\t\n\f\r ]*=/i.test(rest)) {
    rest = rest.replace(/^url[\t\n\f\r ]*=[\t\n\f\r ]*/i, '');
    if (!rest) return { ok: false, reason: 'refresh_invalid_header' };
  }

  let target;
  if (rest[0] === '"' || rest[0] === "'") {
    const quote = rest[0];
    const closeIdx = rest.indexOf(quote, 1);
    if (closeIdx !== -1) {
      if (rest.slice(closeIdx + 1).trim()) return { ok: false, reason: 'refresh_invalid_header' };
      target = rest.slice(1, closeIdx).trim();
    } else {
      target = rest.slice(1).trim();
    }
  } else {
    target = rest.trim();
    if (/[\t\n\f\r ]/.test(target)) return { ok: false, reason: 'refresh_invalid_header' };
  }
  return target ? { ok: true, target } : { ok: false, reason: 'refresh_invalid_header' };
}

/**
 * Extracts and parses every HTTP `Refresh` response header from `rawHeaders` per
 * WHATWG HTML §4.2.5.3, preserving separate header lines, optional `url=` syntax
 * (`0; http://...`, `0, http://...`), optional single/double quotes, and pure
 * delay-only self-refreshes (e.g. `5`). Unparseable non-delay remainders fail closed.
 *
 * @param {readonly string[]} rawHeaders Alternating `[name, value, ...]` header array (`upRes.rawHeaders`).
 * @returns {{ ok: boolean, rawValues: string[], targets: string[], reason?: string }}
 */
export function extractRefreshTargets(rawHeaders = []) {
  const rawValues = [];
  for (let i = 0; i + 1 < rawHeaders.length; i += 2) {
    if (String(rawHeaders[i]).toLowerCase() === 'refresh') {
      rawValues.push(String(rawHeaders[i + 1]));
    }
  }
  const targets = [];
  for (const rawValue of rawValues) {
    const parts = rawValue.split(/,\s+(?=(?:\d+(?:\.\d*)?|\.\d+)\s*(?:[;,]|$))/);
    for (const part of parts) {
      const parsed = parseSingleRefreshDirective(part);
      if (!parsed.ok) return { ok: false, rawValues, targets, reason: parsed.reason };
      if (parsed.target) targets.push(parsed.target);
    }
  }
  return { ok: true, rawValues, targets };
}
