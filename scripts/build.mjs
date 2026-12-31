#!/usr/bin/env node
/**
 * Build script for lite-audit:
 *   1. Cleans `dist/`
 *   2. Emits TypeScript `.d.ts` declarations via `tsc --emitDeclarationOnly`
 *   3. Bundles `src/index.ts` (including `@babel/parser`) into a single ESM module
 *      and `src/cli.ts` referencing `./index.js`, so `lite-audit` ships with
 *      zero runtime npm dependencies.
 */

import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { build } from 'esbuild';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const DIST = path.join(ROOT, 'dist');

fs.rmSync(DIST, { recursive: true, force: true });

// 1. Type-check & emit `.d.ts` declarations
const tscBin = path.join(ROOT, 'node_modules', '.bin', process.platform === 'win32' ? 'tsc.cmd' : 'tsc');
execFileSync(tscBin, ['--emitDeclarationOnly'], { cwd: ROOT, stdio: 'inherit' });

// 2. Bundle library entrypoint (inlines `@babel/parser` -> zero runtime deps)
await build({
  entryPoints: [path.join(ROOT, 'src', 'index.ts')],
  outfile: path.join(DIST, 'index.js'),
  bundle: true,
  format: 'esm',
  platform: 'node',
  target: 'node20',
  minify: true,
  legalComments: 'inline',
  banner: {
    js: '// lite-audit — zero-dependency security, secret, privacy & supply-chain scanner (MIT)',
  },
});

// 3. Bundle CLI entrypoint (reuses `./index.js` so the parser is only bundled once)
await build({
  entryPoints: [path.join(ROOT, 'src', 'cli.ts')],
  outfile: path.join(DIST, 'cli.js'),
  bundle: true,
  format: 'esm',
  platform: 'node',
  target: 'node20',
  minify: true,
  external: ['./index.js'],
});

fs.chmodSync(path.join(DIST, 'cli.js'), 0o755);
