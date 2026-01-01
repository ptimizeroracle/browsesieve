#!/usr/bin/env node
/**
 * @fileoverview Executable CLI entry point for `npx browsesieve`.
 * Keeps `stdout` 100% clean in wrapper mode (delegating all lifecycle/audit
 * logs and errors exclusively to `stderr`).
 */

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  parseCliArgs,
  printUsage,
  runPassthrough,
  runWrappedCommand,
} from '../lib/runner.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

async function main() {
  let parsed;
  try {
    parsed = parseCliArgs(process.argv.slice(2));
  } catch (err) {
    process.stderr.write(`browsesieve error: ${err.message}\n`);
    process.exitCode = 2;
    return;
  }

  if (parsed.mode === 'help') {
    printUsage(process.stderr);
    process.exitCode = 0;
    return;
  }

  if (parsed.mode === 'version') {
    const pkgPath = path.resolve(__dirname, '..', 'package.json');
    const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8'));
    process.stdout.write(`browsesieve ${pkg.version}\n`);
    process.exitCode = 0;
    return;
  }

  try {
    if (parsed.mode === 'passthrough') {
      process.exitCode = await runPassthrough(parsed.args);
      return;
    }
    process.exitCode = await runWrappedCommand(parsed);
  } catch (err) {
    process.stderr.write(`browsesieve error: ${err.message}\n`);
    process.exitCode = 1;
  }
}

await main();
