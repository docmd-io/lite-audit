#!/usr/bin/env node
/**
 * lite-audit : Standalone CLI
 */

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  auditProject,
  formatJson,
  formatSarif,
  formatTerminal,
  RULE_CATALOG,
} from './index.js';
import type { AuditMode, AuditOptions, RulePack, Severity } from './types.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

function readPackageVersion(): string {
  try {
    const pkgPath = path.resolve(__dirname, '..', 'package.json');
    return JSON.parse(fs.readFileSync(pkgPath, 'utf8')).version || '0.1.0';
  } catch {
    return '0.1.0';
  }
}

function printHelp(version: string): void {
  console.log(`
lite-audit v${version}
CodeQL-aligned AST & polyglot security, secret, privacy, and supply-chain scanner.

Usage:
  lite-audit [dir] [options]

Modes:
  (default)             Full repository / directory scan (badges uncommitted & unpushed lines)
  --changed             Scan uncommitted working tree changes + unpushed local commits
  --staged              Scan staged git changes (ideal for pre-commit hooks)
  --diff [ref]          Scan changes relative to a git ref (e.g. origin/main or HEAD~1)
  --pr <number>         Audit a GitHub Pull Request in-memory via \`gh pr diff\`
  --repo <owner/repo>   Target a remote GitHub repository with --pr

Filtering & Config:
  --config <path>       Path to lite-audit.config.{json,mjs,js}
  --no-config           Ignore config files
  --include <paths>     Comma-separated directories or files to scan
  --pack <packs>        Comma-separated packs: codeql,secrets,privacy,supply-chain,actions
  --ignore-rule <ids>   Comma-separated rule IDs to disable
  --severity <level>    Minimum reported severity: low, medium, high, critical
  --fail-on <level>     Minimum severity to exit 1: low, medium, high, critical

Output:
  --json                Output structured JSON report
  --sarif               Output OASIS SARIF 2.1.0 (for GitHub Code Scanning upload-sarif)
  --list-rules          Print all built-in rules and exit
  --skip-header         Compact pipeline output without box header
  --quiet               Print nothing when 0 findings are detected
  --no-color            Disable ANSI colors
  -v, --version         Print version
  -h, --help            Print help
`.trim());
}

function parseSeverity(val: string | undefined): Severity | undefined {
  if (!val) return undefined;
  const up = val.trim().toUpperCase();
  if (up === 'LOW' || up === 'MEDIUM' || up === 'HIGH' || up === 'CRITICAL') {
    return up;
  }
  throw new Error(`Invalid severity "${val}". Expected low, medium, high, or critical.`);
}

async function main(): Promise<void> {
  const argv = process.argv.slice(2);
  const version = readPackageVersion();

  let targetDir: string | undefined;
  let mode: AuditMode = 'full';
  let diffRef: string | undefined;
  let pr: string | undefined;
  let repo: string | undefined;
  let configPath: string | false | undefined;
  let include: string[] | undefined;
  let packs: RulePack[] | undefined;
  const disableRules: string[] = [];
  let minSeverity: Severity | undefined;
  let failOnSeverity: Severity | undefined;
  let format: 'terminal' | 'json' | 'sarif' = 'terminal';
  let skipHeader = false;
  let quiet = false;
  let color: boolean | undefined;

  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '-h' || a === '--help') {
      printHelp(version);
      process.exit(0);
    }
    if (a === '-v' || a === '--version') {
      console.log(version);
      process.exit(0);
    }
    if (a === '--list-rules') {
      for (const r of RULE_CATALOG) {
        console.log(`${r.id.padEnd(46)} ${r.severity.padEnd(9)} ${(r.cwe || '-').padEnd(9)} [${r.pack}] ${r.name}`);
      }
      process.exit(0);
    }
    if (a === '--json') format = 'json';
    else if (a === '--sarif') format = 'sarif';
    else if (a === '--skip-header') skipHeader = true;
    else if (a === '--quiet' || a === '-q') quiet = true;
    else if (a === '--no-color') color = false;
    else if (a === '--changed') mode = 'changed';
    else if (a === '--staged') mode = 'staged';
    else if (a === '--no-config') configPath = false;
    else if (a === '--diff') {
      mode = 'diff';
      if (argv[i + 1] && !argv[i + 1].startsWith('-')) diffRef = argv[++i];
    } else if (a.startsWith('--diff=')) {
      mode = 'diff';
      diffRef = a.slice('--diff='.length);
    } else if (a === '--pr') {
      mode = 'pr';
      pr = argv[++i];
    } else if (a.startsWith('--pr=')) {
      mode = 'pr';
      pr = a.slice('--pr='.length);
    } else if (a === '--repo' || a === '-R') {
      repo = argv[++i];
    } else if (a.startsWith('--repo=')) {
      repo = a.slice('--repo='.length);
    } else if (a === '--config' || a === '-c') {
      configPath = argv[++i];
    } else if (a.startsWith('--config=')) {
      configPath = a.slice('--config='.length);
    } else if (a === '--include') {
      include = (argv[++i] || '').split(',').map((s) => s.trim()).filter(Boolean);
    } else if (a.startsWith('--include=')) {
      include = a.slice('--include='.length).split(',').map((s) => s.trim()).filter(Boolean);
    } else if (a === '--pack' || a === '--packs') {
      packs = (argv[++i] || '').split(',').map((s) => s.trim()) as RulePack[];
    } else if (a.startsWith('--pack=') || a.startsWith('--packs=')) {
      packs = a.split('=')[1].split(',').map((s) => s.trim()) as RulePack[];
    } else if (a === '--ignore-rule' || a === '--disable-rule') {
      disableRules.push(...(argv[++i] || '').split(',').map((s) => s.trim()).filter(Boolean));
    } else if (a.startsWith('--ignore-rule=') || a.startsWith('--disable-rule=')) {
      disableRules.push(...a.split('=')[1].split(',').map((s) => s.trim()).filter(Boolean));
    } else if (a === '--severity') {
      minSeverity = parseSeverity(argv[++i]);
    } else if (a.startsWith('--severity=')) {
      minSeverity = parseSeverity(a.slice('--severity='.length));
    } else if (a === '--fail-on') {
      failOnSeverity = parseSeverity(argv[++i]);
    } else if (a.startsWith('--fail-on=')) {
      failOnSeverity = parseSeverity(a.slice('--fail-on='.length));
    } else if (!a.startsWith('-') && !targetDir) {
      targetDir = a;
    }
  }

  const options: AuditOptions = {
    cwd: targetDir ? path.resolve(process.cwd(), targetDir) : process.cwd(),
    configPath,
    mode,
    diffRef,
    pr,
    repo,
    ...(include ? { include } : {}),
    ...(packs ? { packs } : {}),
    ...(disableRules.length > 0 ? { disableRules } : {}),
    ...(minSeverity ? { minSeverity } : {}),
    ...(failOnSeverity ? { failOnSeverity } : {}),
  };

  const report = await auditProject(options);

  if (format === 'json') {
    console.log(formatJson(report));
  } else if (format === 'sarif') {
    console.log(formatSarif(report, version));
  } else {
    const rendered = formatTerminal(report, { skipHeader, quiet, color });
    if (rendered) console.log(rendered);
  }

  process.exit(report.exitCode);
}

main().catch((err) => {
  console.error(`lite-audit error: ${err?.message || err}`);
  process.exit(2);
});
