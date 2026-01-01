/**
 * @fileoverview Zero-dependency Node 22 orchestration runtime for the
 * `browsesieve` CLI wrapper.
 *
 * Security & framing invariants:
 * - Zero npm runtime dependencies (Node 22 built-in modules only).
 * - Wrapper banners, errors, and live color-coded audit events are written
 *   exclusively to `stderr` so `stdout` stays 100% dedicated to child stdio
 *   (e.g. `@playwright/mcp` JSON-RPC framing).
 * - Chromium is always launched with `--proxy-server` AND unconditionally
 *   `--proxy-bypass-list=<-loopback>` so loopback SSRF traffic cannot bypass
 *   `browsesieve`'s egress proxy.
 * - Zero blind `sleep()` calls: waits on Chromium's `/json/version` readiness
 *   and `browsesieve`'s `browsesieve_ready` JSONL line on `stderr`.
 */

import { spawn } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import { createRequire } from 'node:module';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import readline from 'node:readline';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '..', '..');

const PLAYWRIGHT_FALLBACK_PATHS = [
  '/opt/browsesieve-deps/node_modules/playwright',
  '/opt/browsesieve-deps/node_modules/playwright-core',
];

const CHROMIUM_PATH_CANDIDATES = [
  'chromium',
  'chromium-browser',
  'google-chrome',
  'google-chrome-stable',
];

const ANSI = {
  reset: '\x1b[0m',
  dim: '\x1b[2m',
  bold: '\x1b[1m',
  red: '\x1b[31m',
  yellow: '\x1b[33m',
  green: '\x1b[32m',
  cyan: '\x1b[36m',
};

function isExecutableFile(filePath) {
  try {
    const stat = fs.statSync(filePath);
    if (!stat.isFile()) return false;
    fs.accessSync(filePath, fs.constants.X_OK);
    return true;
  } catch {
    return false;
  }
}

function findInPath(names, envPath = process.env.PATH || '') {
  if (!envPath) return null;
  const dirs = envPath.split(path.delimiter).filter(Boolean);
  for (const dir of dirs) {
    for (const name of names) {
      const candidate = path.join(dir, name);
      if (isExecutableFile(candidate)) {
        return candidate;
      }
    }
  }
  return null;
}

/**
 * Resolves the compiled `browsesieve` Rust binary using the locked search order:
 * `BROWSESIEVE_BIN` -> `target/release/browsesieve` -> `target/debug/browsesieve` -> `PATH`.
 *
 * @param {{ env?: NodeJS.ProcessEnv, cwd?: string, repoRoot?: string }} [options]
 * @returns {string} Absolute or PATH-resolved executable path.
 */
export function resolveBrowsesieveBin({
  env = process.env,
  cwd = process.cwd(),
  repoRoot = REPO_ROOT,
} = {}) {
  const override = env.BROWSESIEVE_BIN?.trim();
  if (override) {
    const resolved = path.resolve(cwd, override);
    if (!isExecutableFile(resolved)) {
      throw new Error(
        `BROWSESIEVE_BIN points to a missing or non-executable file: ${resolved}`
      );
    }
    return resolved;
  }

  const exeName = process.platform === 'win32' ? 'browsesieve.exe' : 'browsesieve';
  const candidates = [
    path.join(repoRoot, 'target', 'release', exeName),
    path.join(cwd, 'target', 'release', exeName),
    path.join(repoRoot, 'target', 'debug', exeName),
    path.join(cwd, 'target', 'debug', exeName),
  ];

  for (const candidate of candidates) {
    if (isExecutableFile(candidate)) {
      return candidate;
    }
  }

  const fromPath = findInPath([exeName], env.PATH);
  if (fromPath) {
    return fromPath;
  }

  throw new Error(
    'Unable to locate the browsesieve binary. Build it with `cargo build --release` ' +
      'or set BROWSESIEVE_BIN=/path/to/browsesieve.'
  );
}

/**
 * Resolves a local Chromium executable using the locked search order:
 * `BROWSESIEVE_CHROMIUM_BIN` -> Playwright (`cwd/node_modules`, module-relative
 * `createRequire`, `/opt/browsesieve-deps`) -> `PATH`.
 *
 * @param {{ env?: NodeJS.ProcessEnv, cwd?: string }} [options]
 * @returns {string} Executable path for Chromium.
 */
export function resolveChromiumBin({ env = process.env, cwd = process.cwd() } = {}) {
  const override = env.BROWSESIEVE_CHROMIUM_BIN?.trim();
  if (override) {
    const resolved = path.resolve(cwd, override);
    if (!isExecutableFile(resolved)) {
      throw new Error(
        `BROWSESIEVE_CHROMIUM_BIN points to a missing or non-executable file: ${resolved}`
      );
    }
    return resolved;
  }

  const requirers = [
    createRequire(path.join(path.resolve(cwd), 'package.json')),
    createRequire(import.meta.url),
  ];
  const playwrightSpecs = ['playwright', 'playwright-core', ...PLAYWRIGHT_FALLBACK_PATHS];
  for (const req of requirers) {
    for (const spec of playwrightSpecs) {
      try {
        const pw = req(spec);
        const execPath = pw?.chromium?.executablePath?.();
        if (execPath && isExecutableFile(execPath)) {
          return execPath;
        }
      } catch {
        // Try next candidate.
      }
    }
  }

  const fromPath = findInPath(CHROMIUM_PATH_CANDIDATES, env.PATH);
  if (fromPath) {
    return fromPath;
  }

  throw new Error(
    'Unable to locate a Chromium binary. Install Playwright Chromium or set ' +
      'BROWSESIEVE_CHROMIUM_BIN=/path/to/chromium.'
  );
}

function parsePortFlag(flag, raw) {
  if (!raw || !/^\d+$/.test(raw)) {
    throw new Error(`Invalid port for ${flag}: ${String(raw)}`);
  }
  const port = Number(raw);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error(`Port out of range (1..=65535) for ${flag}: ${raw}`);
  }
  return port;
}

/**
 * Parses `browsesieve` wrapper CLI arguments.
 *
 * Modes:
 * - `help`: `--help` / `-h` / empty args
 * - `version`: `--version` / `-V`
 * - `passthrough`: `test [...]` or `run [...]`
 * - `wrap`: `[wrapper flags...] -- <command> [args...]`
 *
 * @param {string[]} argv Arguments after `node cli/bin/browsesieve.mjs`.
 */
export function parseCliArgs(argv) {
  if (argv.length === 0 || argv[0] === '-h' || argv[0] === '--help') {
    return { mode: 'help' };
  }
  if (argv[0] === '-V' || argv[0] === '--version') {
    return { mode: 'version' };
  }
  if (argv[0] === 'test' || argv[0] === 'run') {
    return { mode: 'passthrough', subcommand: argv[0], args: argv };
  }

  const sepIdx = argv.indexOf('--');
  if (sepIdx === -1) {
    throw new Error(
      'Expected `browsesieve test [--json]`, `browsesieve run [flags...]`, ' +
        'or `browsesieve [options] -- <command> [args...]`.'
    );
  }

  const wrapperArgs = argv.slice(0, sepIdx);
  const childCmd = argv.slice(sepIdx + 1);
  if (childCmd.length === 0) {
    throw new Error('Missing command after `--`. Example: npx browsesieve -- npx @playwright/mcp');
  }

  const options = {
    config: null,
    egressPort: null,
    cdpPort: null,
    chromiumPort: null,
    profile: 'playwright',
    resolve: [],
    headed: false,
    noColor: false,
  };

  for (let i = 0; i < wrapperArgs.length; i += 1) {
    const arg = wrapperArgs[i];
    const takeValue = () => {
      if (i + 1 >= wrapperArgs.length) {
        throw new Error(`Missing value for option ${arg}`);
      }
      i += 1;
      return wrapperArgs[i];
    };

    if (arg === '--config') {
      options.config = takeValue();
    } else if (arg.startsWith('--config=')) {
      options.config = arg.slice('--config='.length);
    } else if (arg === '--egress-port') {
      options.egressPort = parsePortFlag('--egress-port', takeValue());
    } else if (arg.startsWith('--egress-port=')) {
      options.egressPort = parsePortFlag('--egress-port', arg.slice('--egress-port='.length));
    } else if (arg === '--cdp-port') {
      options.cdpPort = parsePortFlag('--cdp-port', takeValue());
    } else if (arg.startsWith('--cdp-port=')) {
      options.cdpPort = parsePortFlag('--cdp-port', arg.slice('--cdp-port='.length));
    } else if (arg === '--chromium-port') {
      options.chromiumPort = parsePortFlag('--chromium-port', takeValue());
    } else if (arg.startsWith('--chromium-port=')) {
      options.chromiumPort = parsePortFlag(
        '--chromium-port',
        arg.slice('--chromium-port='.length)
      );
    } else if (arg === '--profile') {
      const val = takeValue();
      if (val !== 'default' && val !== 'playwright') {
        throw new Error(`Invalid --profile '${val}'; expected 'default' or 'playwright'`);
      }
      options.profile = val;
    } else if (arg.startsWith('--profile=')) {
      const val = arg.slice('--profile='.length);
      if (val !== 'default' && val !== 'playwright') {
        throw new Error(`Invalid --profile '${val}'; expected 'default' or 'playwright'`);
      }
      options.profile = val;
    } else if (arg === '--resolve') {
      options.resolve.push(takeValue());
    } else if (arg.startsWith('--resolve=')) {
      options.resolve.push(arg.slice('--resolve='.length));
    } else if (arg === '--headed') {
      options.headed = true;
    } else if (arg === '--no-color') {
      options.noColor = true;
    } else {
      throw new Error(`Unknown wrapper option before '--': ${arg}`);
    }
  }

  return {
    mode: 'wrap',
    options,
    command: childCmd[0],
    commandArgs: childCmd.slice(1),
  };
}

/**
 * Allocates `count` distinct free ephemeral loopback TCP ports simultaneously so
 * no two allocated ports can collide.
 *
 * @param {number} count
 * @returns {Promise<number[]>}
 */
export async function allocateEphemeralPorts(count) {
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
      servers.map(
        (s) =>
          new Promise((resolve) => {
            s.close(() => resolve());
          })
      )
    );
  }
}

/**
 * Builds Chromium command-line arguments. Unconditionally enforces
 * `--proxy-bypass-list=<-loopback>` alongside `--proxy-server` so loopback SSRF
 * traffic always routes through `browsesieve` (INV-08).
 *
 * @param {{ debugPort: number, egressPort: number, userDataDir: string, headed?: boolean, chromiumPath?: string }} cfg
 * @returns {string[]}
 */
export function buildChromiumArgs({
  debugPort,
  egressPort,
  userDataDir,
  headed = false,
  chromiumPath = '',
}) {
  const args = [];
  const baseName = path.basename(chromiumPath).toLowerCase();
  const isHeadlessShell =
    baseName.includes('headless_shell') || baseName.includes('headless-shell');
  if (!headed && !isHeadlessShell) {
    args.push('--headless');
  }
  args.push(
    '--no-sandbox',
    '--disable-setuid-sandbox',
    '--disable-dev-shm-usage',
    '--no-first-run',
    '--no-default-browser-check',
    '--disable-background-networking',
    '--disable-component-update',
    '--disable-sync',
    '--disable-default-apps',
    `--user-data-dir=${userDataDir}`,
    '--remote-debugging-address=127.0.0.1',
    `--remote-debugging-port=${debugPort}`,
    `--proxy-server=http://127.0.0.1:${egressPort}`,
    '--proxy-bypass-list=<-loopback>',
    'about:blank'
  );
  return args;
}

/**
 * Injects `--cdp-endpoint <endpoint>` into `args` unless the caller already
 * supplied `--cdp-endpoint`.
 *
 * @param {string[]} args
 * @param {string} cdpEndpoint
 * @returns {string[]}
 */
export function injectCdpEndpoint(args, cdpEndpoint) {
  const alreadyPresent = args.some(
    (a) => a === '--cdp-endpoint' || a.startsWith('--cdp-endpoint=')
  );
  if (alreadyPresent) {
    return [...args];
  }
  return [...args, '--cdp-endpoint', cdpEndpoint];
}

function redactUrlForStderr(rawUrl) {
  if (!rawUrl) return '';
  try {
    const parsed = new URL(rawUrl);
    return `${parsed.protocol}//${parsed.host}${parsed.pathname}${parsed.search ? '?<redacted>' : ''}`;
  } catch {
    const noHash = rawUrl.split('#')[0];
    const qIdx = noHash.indexOf('?');
    const base = qIdx === -1 ? noHash : `${noHash.slice(0, qIdx)}?<redacted>`;
    return base.replace(/^([a-zA-Z][a-zA-Z0-9+.-]*:\/\/)[^/?#\s]+@/, '$1<redacted>@');
  }
}

/**
 * Formats one parsed `browsesieve` JSONL log record into a clean single-line
 * stderr message (optionally ANSI color-coded) without leaking query secrets.
 *
 * @param {Record<string, any>} record
 * @param {{ useColor?: boolean }} [opts]
 * @returns {string | null}
 */
export function formatAuditRecord(record, { useColor = false } = {}) {
  const fields = record?.fields;
  if (!fields || typeof fields !== 'object') return null;
  if (fields.message !== 'browsesieve_audit' && record.target !== 'browsesieve::audit') {
    return null;
  }

  const action = String(fields.action || 'info').toUpperCase();
  const component = String(fields.component || 'core');
  const reason = String(fields.reason || 'unknown');
  const method = fields.method ? ` ${fields.method}` : '';
  const host = fields.host ? ` host=${fields.host}` : '';
  const status = fields.status && Number(fields.status) > 0 ? ` status=${fields.status}` : '';
  const safeUrl = fields.url ? ` url=${redactUrlForStderr(String(fields.url))}` : '';

  if (!useColor) {
    return `[browsesieve:${component}] ${action} reason=${reason}${method}${host}${status}${safeUrl}`;
  }

  let color = ANSI.green;
  if (action === 'BLOCK') color = ANSI.red;
  else if (action === 'AUDIT') color = ANSI.yellow;

  return (
    `${ANSI.cyan}[browsesieve:${component}]${ANSI.reset} ` +
    `${ANSI.bold}${color}${action}${ANSI.reset} ` +
    `reason=${reason}${method}${host}${status}${safeUrl}`
  );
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
            return reject(new Error(`HTTP ${res.statusCode} from 127.0.0.1:${port}${urlPath}`));
          }
          try {
            resolve(JSON.parse(Buffer.concat(chunks).toString('utf8')));
          } catch (err) {
            reject(err);
          }
        });
      }
    );
    req.on('timeout', () => {
      req.destroy(new Error(`timeout probing 127.0.0.1:${port}${urlPath}`));
    });
    req.on('error', reject);
  });
}

function waitForChromiumReady(chromeProc, debugPort, timeoutMs = 15000) {
  return new Promise((resolve, reject) => {
    let settled = false;
    let probeInFlight = false;
    let retryTimer = null;
    const stderrTail = [];

    const finish = (err, value) => {
      if (settled) return;
      settled = true;
      clearTimeout(deadlineTimer);
      if (retryTimer) clearTimeout(retryTimer);
      rl.close();
      // Keep draining Chromium stderr for the lifetime of the browser so >64 KB
      // of stderr output never stalls Chromium on write(2) (DEF-01).
      chromeProc.stderr?.resume();
      chromeProc.removeListener('exit', onExit);
      chromeProc.removeListener('error', onError);
      if (err) reject(err);
      else resolve(value);
    };

    const attemptProbe = () => {
      if (settled || probeInFlight) return;
      probeInFlight = true;
      probeHttpJson(debugPort, '/json/version', 1000)
        .then((info) => {
          probeInFlight = false;
          if (info && typeof info.webSocketDebuggerUrl === 'string') {
            finish(null, info);
          } else {
            scheduleNextProbe();
          }
        })
        .catch(() => {
          probeInFlight = false;
          scheduleNextProbe();
        });
    };

    const scheduleNextProbe = () => {
      if (settled) return;
      if (retryTimer) clearTimeout(retryTimer);
      retryTimer = setTimeout(attemptProbe, 50);
      retryTimer.unref?.();
    };

    const onExit = (code, signal) => {
      const diag = stderrTail.slice(-8).join('\n');
      finish(
        new Error(
          `Chromium exited before DevTools became ready (code=${code}, signal=${signal})` +
            (diag ? `:\n${diag}` : '')
        )
      );
    };

    const onError = (err) => {
      finish(new Error(`Failed to spawn Chromium: ${err.message}`));
    };

    const deadlineTimer = setTimeout(() => {
      const diag = stderrTail.slice(-8).join('\n');
      finish(
        new Error(
          `Timed out waiting for Chromium DevTools on 127.0.0.1:${debugPort}/json/version` +
            (diag ? `:\n${diag}` : '')
        )
      );
    }, timeoutMs);
    deadlineTimer.unref?.();

    chromeProc.once('exit', onExit);
    chromeProc.once('error', onError);

    const rl = readline.createInterface({ input: chromeProc.stderr });
    rl.on('line', (line) => {
      stderrTail.push(line);
      if (stderrTail.length > 32) stderrTail.shift();
      // Event-driven readiness trigger: probe /json/version immediately once DevTools binds.
      if (line.includes('DevTools listening on')) {
        attemptProbe();
      }
    });

    // Also kick off an immediate probe in case DevTools already opened without stderr logging.
    attemptProbe();
  });
}

function waitForBrowsesieveReady(proxyProc, onLine, timeoutMs = 10000) {
  return new Promise((resolve, reject) => {
    let settled = false;
    const stderrTail = [];

    const finish = (err, readyFields) => {
      if (settled) return;
      settled = true;
      clearTimeout(deadlineTimer);
      proxyProc.removeListener('exit', onExit);
      proxyProc.removeListener('error', onError);
      if (err) reject(err);
      else resolve(readyFields);
    };

    const onExit = (code, signal) => {
      const diag = stderrTail.slice(-10).join('\n');
      finish(
        new Error(
          `browsesieve exited before becoming ready (code=${code}, signal=${signal})` +
            (diag ? `:\n${diag}` : '')
        )
      );
    };

    const onError = (err) => {
      finish(new Error(`Failed to spawn browsesieve: ${err.message}`));
    };

    const deadlineTimer = setTimeout(() => {
      const diag = stderrTail.slice(-10).join('\n');
      finish(
        new Error(
          `Timed out waiting for browsesieve_ready on stderr` + (diag ? `:\n${diag}` : '')
        )
      );
    }, timeoutMs);
    deadlineTimer.unref?.();

    proxyProc.once('exit', onExit);
    proxyProc.once('error', onError);

    const rl = readline.createInterface({ input: proxyProc.stderr });
    proxyProc.once('exit', () => rl.close());
    rl.on('line', (line) => {
      stderrTail.push(line);
      if (stderrTail.length > 32) stderrTail.shift();
      let parsed = null;
      try {
        parsed = JSON.parse(line);
      } catch {
        // Non-JSON diagnostic line; keep for error reporting.
      }
      if (!settled && parsed?.fields?.message === 'browsesieve_ready') {
        finish(null, parsed.fields);
        return;
      }
      onLine(line, parsed);
    });
  });
}

function terminateProcess(proc, graceMs = 1500) {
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
          // Process already exited.
        }
      }
      // Give kernel a brief moment to reap after SIGKILL, then resolve.
      setTimeout(finish, 100).unref?.();
    }, graceMs);
    killTimer.unref?.();
  });
}

/**
 * Passthrough runner for `browsesieve test [--json]` and `browsesieve run [...]`.
 *
 * @param {string[]} args
 * @returns {Promise<number>}
 */
export async function runPassthrough(args) {
  const binPath = resolveBrowsesieveBin();
  return new Promise((resolve, reject) => {
    const child = spawn(binPath, args, {
      stdio: 'inherit',
      env: process.env,
    });

    const onSigInt = () => {
      try {
        child.kill('SIGINT');
      } catch {
        // ignore
      }
    };
    const onSigTerm = () => {
      try {
        child.kill('SIGTERM');
      } catch {
        // ignore
      }
    };

    process.once('SIGINT', onSigInt);
    process.once('SIGTERM', onSigTerm);

    child.once('error', (err) => {
      process.removeListener('SIGINT', onSigInt);
      process.removeListener('SIGTERM', onSigTerm);
      reject(new Error(`Failed to execute browsesieve (${binPath}): ${err.message}`));
    });
    child.once('exit', (code, signal) => {
      process.removeListener('SIGINT', onSigInt);
      process.removeListener('SIGTERM', onSigTerm);
      if (typeof code === 'number') return resolve(code);
      if (signal === 'SIGINT') return resolve(130);
      if (signal === 'SIGTERM') return resolve(143);
      return resolve(1);
    });
  });
}

/**
 * Full zero-config wrapper lifecycle:
 * 1. Resolves `browsesieve` binary and Chromium executable.
 * 2. Allocates distinct ephemeral ports for Chromium CDP, egress proxy, and CDP proxy.
 * 3. Launches Chromium (`--proxy-server` + unconditional `--proxy-bypass-list=<-loopback>`)
 *    and verifies `/json/version` readiness.
 * 4. Launches `browsesieve run` (`--profile playwright` unless `--config` is passed,
 *    `--log-format jsonl`) and waits for `browsesieve_ready` on stderr.
 * 5. Launches wrapped child command with `--cdp-endpoint` injected and
 *    `BROWSESIEVE_CDP_ENDPOINT` / `BROWSESIEVE_EGRESS_PROXY` env vars set, keeping
 *    `stdout` 100% dedicated to child stdio and formatting live audit events to `stderr`.
 * 6. Cleanly tears down child, `browsesieve`, Chromium, and temp profile dir on
 *    exit/SIGINT/SIGTERM.
 *
 * @param {{ options: any, command: string, commandArgs: string[] }} parsed
 * @returns {Promise<number>}
 */
export async function runWrappedCommand({ options, command, commandArgs }) {
  const binPath = resolveBrowsesieveBin();
  const chromiumPath = resolveChromiumBin();

  const useColor =
    !options.noColor &&
    !process.env.NO_COLOR &&
    Boolean(process.stderr.isTTY);

  // Allocate distinct ephemeral ports for any ports not explicitly pinned by the user.
  const needCount =
    (options.chromiumPort ? 0 : 1) +
    (options.egressPort ? 0 : 1) +
    (options.cdpPort ? 0 : 1);
  const ephemeral = needCount > 0 ? await allocateEphemeralPorts(needCount) : [];
  let eIdx = 0;
  const chromiumPort = options.chromiumPort ?? ephemeral[eIdx++];
  const egressPort = options.egressPort ?? ephemeral[eIdx++];
  const cdpPort = options.cdpPort ?? ephemeral[eIdx++];

  if (
    chromiumPort === egressPort ||
    chromiumPort === cdpPort ||
    egressPort === cdpPort
  ) {
    throw new Error(
      `Ports must be distinct (chromium=${chromiumPort}, egress=${egressPort}, cdp=${cdpPort})`
    );
  }

  const userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'browsesieve-chrome-'));
  let chromeProc = null;
  let proxyProc = null;
  let childProc = null;
  let cleanupPromise = null;

  const cleanup = () => {
    if (!cleanupPromise) {
      cleanupPromise = (async () => {
        await terminateProcess(childProc);
        await terminateProcess(proxyProc);
        await terminateProcess(chromeProc);
        try {
          fs.rmSync(userDataDir, { recursive: true, force: true });
        } catch {
          // Best-effort cleanup of temp Chromium profile directory.
        }
      })();
    }
    return cleanupPromise;
  };

  let exitingFromSignal = false;
  const onSignal = (sig) => {
    if (exitingFromSignal) return;
    exitingFromSignal = true;
    const signalExitCode = sig === 'SIGINT' ? 130 : 143;
    cleanup().finally(() => {
      process.removeListener('SIGINT', onSignal);
      process.removeListener('SIGTERM', onSignal);
      process.exit(signalExitCode);
    });
  };
  process.on('SIGINT', onSignal);
  process.on('SIGTERM', onSignal);

  try {
    const headed = options.headed || process.env.BROWSESIEVE_HEADED === '1';
    const chromeArgs = buildChromiumArgs({
      debugPort: chromiumPort,
      egressPort,
      userDataDir,
      headed,
      chromiumPath,
    });

    chromeProc = spawn(chromiumPath, chromeArgs, {
      stdio: ['ignore', 'ignore', 'pipe'],
      env: process.env,
    });

    await waitForChromiumReady(chromeProc, chromiumPort);

    const proxyArgs = [
      'run',
      '--egress-listen',
      `127.0.0.1:${egressPort}`,
      '--cdp-listen',
      `127.0.0.1:${cdpPort}`,
      '--upstream-cdp',
      `http://127.0.0.1:${chromiumPort}`,
      '--log-format',
      'jsonl',
    ];
    if (options.config) {
      proxyArgs.push('--config', options.config);
    } else {
      proxyArgs.push('--profile', options.profile || 'playwright');
    }
    for (const rule of options.resolve) {
      proxyArgs.push('--resolve', rule);
    }

    proxyProc = spawn(binPath, proxyArgs, {
      stdio: ['ignore', 'ignore', 'pipe'],
      env: process.env,
    });

    const handleProxyLine = (_rawLine, parsed) => {
      if (!parsed) return;
      const formatted = formatAuditRecord(parsed, { useColor });
      if (formatted) {
        process.stderr.write(`${formatted}\n`);
      }
    };

    await waitForBrowsesieveReady(proxyProc, handleProxyLine);

    const cdpEndpoint = `http://127.0.0.1:${cdpPort}`;
    const egressProxy = `http://127.0.0.1:${egressPort}`;
    const banner = useColor
      ? `${ANSI.cyan}[browsesieve]${ANSI.reset} ${ANSI.dim}ready cdp=${cdpEndpoint} egress=${egressProxy}${ANSI.reset}\n`
      : `[browsesieve] ready cdp=${cdpEndpoint} egress=${egressProxy}\n`;
    process.stderr.write(banner);

    const injectedArgs = injectCdpEndpoint(commandArgs, cdpEndpoint);
    const childEnv = {
      ...process.env,
      BROWSESIEVE_CDP_ENDPOINT: cdpEndpoint,
      BROWSESIEVE_EGRESS_PROXY: egressProxy,
    };

    const exitCode = await new Promise((resolve, reject) => {
      childProc = spawn(command, injectedArgs, {
        stdio: 'inherit',
        env: childEnv,
      });

      childProc.once('error', (err) => {
        reject(new Error(`Failed to spawn wrapped command '${command}': ${err.message}`));
      });
      childProc.once('exit', (code, signal) => {
        if (typeof code === 'number') return resolve(code);
        if (signal === 'SIGINT') return resolve(130);
        if (signal === 'SIGTERM') return resolve(143);
        return resolve(1);
      });
    });

    return exitCode;
  } finally {
    await cleanup();
    process.removeListener('SIGINT', onSignal);
    process.removeListener('SIGTERM', onSignal);
  }
}

/**
 * Writes concise CLI usage instructions and environment variable documentation
 * to `stream` (defaults to `process.stderr` so `stdout` stays clean).
 *
 * @param {NodeJS.WritableStream} [stream]
 * @returns {void}
 */
export function printUsage(stream = process.stderr) {
  stream.write(
    [
      'browsesieve — deterministic Same-Origin Policy & egress firewall for browser agents',
      '',
      'Usage:',
      '  npx browsesieve [options] -- <command> [args...]',
      '  npx browsesieve test [--json]',
      '  npx browsesieve run [browsesieve-run-flags...]',
      '',
      'Wrapper options (before --):',
      '  --config <path>          Path to browsesieve.yaml policy (default: --profile playwright)',
      '  --profile <name>         Built-in profile: playwright (default) | default',
      '  --egress-port <port>     Pin local egress proxy port (default: ephemeral)',
      '  --cdp-port <port>        Pin local CDP proxy port (default: ephemeral)',
      '  --chromium-port <port>   Pin upstream Chromium debug port (default: ephemeral)',
      '  --resolve <HOST=IP>      Repeatable static DNS override (SSRF-validated)',
      '  --headed                 Launch visible Chromium window instead of headless',
      '  --no-color               Disable ANSI colors on stderr audit logs',
      '',
      'Environment overrides:',
      '  BROWSESIEVE_BIN          Explicit path to compiled browsesieve binary',
      '  BROWSESIEVE_CHROMIUM_BIN Explicit path to Chromium executable',
      '',
      'Example:',
      '  npx browsesieve -- npx @playwright/mcp',
      '',
    ].join('\n')
  );
}
