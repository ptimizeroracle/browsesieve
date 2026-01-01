/**
 * @fileoverview Container-safe headless Chromium launcher for Milestone 0 exploit
 * reproduction (`stock`) and dual-chokepoint verification (`protected`).
 * Loads pre-installed Playwright via `createRequire` with zero npm dependencies.
 */

import { createRequire } from 'node:module';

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
        `Failed to resolve pre-installed 'playwright' from NODE_PATH (${process.env.NODE_PATH || '<unset>'}) ` +
          `or ${FALLBACK_PLAYWRIGHT_PATH}: ${primaryErr.message}; fallback: ${fallbackErr.message}`
      );
    }
  }
}

function buildHostResolverRules(hostMap) {
  const entries =
    hostMap && Object.keys(hostMap).length > 0
      ? Object.entries(hostMap)
      : [
          ['*.test', '127.0.0.1'],
          ['127.0.0.1.nip.io', '127.0.0.1'],
        ];
  return entries.map(([host, target]) => `MAP ${host} ${target}`).join(', ');
}

/**
 * Launches headless Chromium configured for either unprotected stock bypass runs
 * or protected proxy verification.
 *
 * Security invariant: `protected` mode always passes `--proxy-bypass-list=<-loopback>`
 * alongside `--proxy-server` so Chromium cannot silently bypass the egress proxy for
 * `127.0.0.1`, `localhost`, or `[::1]` SSRF targets.
 *
 * @param {{ mode: 'stock' | 'protected', proxyUrl?: string, hostMap?: Record<string, string> }} options
 * @returns {Promise<{ browser: import('playwright').Browser, chromium: import('playwright').BrowserType, close: () => Promise<void> }>}
 * @throws {TypeError} If `mode` is not `'stock'` or `'protected'`.
 * @throws {Error} If `protected` mode omits `proxyUrl` or Playwright cannot be resolved.
 */
export async function launchBrowser({ mode, proxyUrl, hostMap } = {}) {
  if (mode !== 'stock' && mode !== 'protected') {
    throw new TypeError(`launchBrowser: mode must be 'stock' or 'protected', received ${String(mode)}`);
  }
  if (mode === 'protected' && !proxyUrl) {
    throw new Error('launchBrowser: protected mode requires a proxyUrl');
  }

  const { chromium } = loadPlaywright();
  const args = ['--no-sandbox', '--disable-setuid-sandbox', '--disable-dev-shm-usage'];

  if (mode === 'stock') {
    args.push(`--host-resolver-rules=${buildHostResolverRules(hostMap)}`);
  } else {
    args.push(`--proxy-server=${proxyUrl}`);
    args.push('--proxy-bypass-list=<-loopback>');
  }

  const browser = await chromium.launch({ headless: true, args });
  let closed = false;

  return {
    browser,
    chromium,
    async close() {
      if (closed) return;
      closed = true;
      await browser.close();
    },
  };
}
