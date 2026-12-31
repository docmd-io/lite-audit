/**
 * lite-audit : Ultra Lightweight AST Security, Secret, Privacy & Supply-Chain Scanner
 */

import fs from 'node:fs';
import path from 'node:path';
import { auditPackageJsonText } from './analyzers/manifest.js';
import { auditPolyglotText, POLYGLOT_EXTENSIONS } from './analyzers/polyglot.js';
import {
  AST_EXTENSIONS,
  auditSourceText,
  extractEjsScriptPreservingLines,
  extractHtmlScriptPreservingLines,
  hasInlineIgnore,
  HTML_SCRIPT_EXTENSIONS,
  SOURCE_EXTENSIONS,
} from './analyzers/source.js';
import { auditWorkflowText } from './analyzers/workflow.js';
import {
  DEFAULT_EXCLUDE_DIRS,
  isMinifiedOrVendoredFile,
  loadAuditConfig,
  matchesPathPattern,
  normalizeOptions,
  type NormalizedAuditOptions,
} from './config.js';
import {
  applyUnifiedDiffToContent,
  collectLocalCommitAndWorkingDiff,
  fetchGitHubPrDiff,
  parseUnifiedDiff,
  tryGitOutput,
} from './diff.js';
import { formatJson, formatSarif, formatTerminal, type TerminalFormatOptions } from './formatters.js';
import {
  defineConfig,
  defineRule,
  getRules,
  RULE_CATALOG,
  RULE_IDS,
  RULE_MAP,
  SEVERITY_RANK,
} from './rules.js';
import type {
  AuditFinding,
  AuditMode,
  AuditOptions,
  AuditReport,
  AuditSummary,
  CustomRule,
  CustomRuleMatch,
  DiffHunk,
  DiffHunkLine,
  FileDiff,
  LiteAuditConfig,
  RuleCheckContext,
  RuleDefinition,
  RuleOverride,
  RulePack,
  Severity,
} from './types.js';

export {
  AST_EXTENSIONS,
  HTML_SCRIPT_EXTENSIONS,
  POLYGLOT_EXTENSIONS,
  SOURCE_EXTENSIONS,
  DEFAULT_EXCLUDE_DIRS,
  RULE_CATALOG,
  RULE_IDS,
  RULE_MAP,
  SEVERITY_RANK,
  getRules,
  defineRule,
  defineConfig,
  isMinifiedOrVendoredFile,
  loadAuditConfig,
  normalizeOptions,
  auditSourceText,
  auditPolyglotText,
  auditPackageJsonText,
  auditWorkflowText,
  extractEjsScriptPreservingLines,
  extractHtmlScriptPreservingLines,
  hasInlineIgnore,
  parseUnifiedDiff,
  applyUnifiedDiffToContent,
  fetchGitHubPrDiff,
  formatTerminal,
  formatJson,
  formatSarif,
};

export type {
  Severity,
  RulePack,
  AuditMode,
  RuleDefinition,
  RuleCheckContext,
  CustomRuleMatch,
  CustomRule,
  RuleOverride,
  LiteAuditConfig,
  AuditOptions,
  AuditFinding,
  AuditSummary,
  AuditReport,
  DiffHunkLine,
  DiffHunk,
  FileDiff,
  NormalizedAuditOptions,
  TerminalFormatOptions,
};

function isExcludedRelPath(relPath: string, opts: NormalizedAuditOptions): boolean {
  const norm = relPath.replace(/\\/g, '/');
  const parts = norm.split('/');
  for (let i = 0; i < parts.length - 1; i++) {
    if (opts.excludeDirs.has(parts[i])) return true;
  }
  if (opts.exclude.length > 0 && matchesPathPattern(norm, opts.exclude)) return true;
  const isExplicitlyIncluded = Boolean(
    opts.include?.some((inc) => inc.replace(/\\/g, '/').replace(/^\.\//, '') === norm)
  );
  if (!isExplicitlyIncluded && isMinifiedOrVendoredFile(norm)) return true;
  return false;
}

function routeFileAudit(
  relPath: string,
  content: string,
  opts: NormalizedAuditOptions
): { scanned: boolean; findings: AuditFinding[] } {
  const norm = relPath.replace(/\\/g, '/');
  if (isExcludedRelPath(norm, opts)) return { scanned: false, findings: [] };

  const base = path.basename(norm);
  const ext = path.extname(norm).toLowerCase();

  if (
    norm.startsWith('.github/workflows/') &&
    (ext === '.yml' || ext === '.yaml')
  ) {
    return { scanned: true, findings: auditWorkflowText(content, norm, opts) };
  }

  if (base === 'package.json') {
    return { scanned: true, findings: auditPackageJsonText(content, norm, opts) };
  }

  if (
    AST_EXTENSIONS.has(ext) ||
    ((ext === '.ejs' || HTML_SCRIPT_EXTENSIONS.has(ext)) && opts.allowTemplates)
  ) {
    return { scanned: true, findings: auditSourceText(content, norm, opts) };
  }

  if (POLYGLOT_EXTENSIONS.has(ext)) {
    const polyFindings = auditPolyglotText(content, norm, opts);
    if (opts.customRules.length > 0) {
      const customHits = auditSourceText(content, norm, {
        ...opts,
        packs: new Set(['custom']),
      });
      return { scanned: true, findings: [...polyFindings, ...customHits] };
    }
    return { scanned: true, findings: polyFindings };
  }

  // Allow custom text rules targeting arbitrary file extensions (e.g. `.md`, `.toml`, `.html`)
  if (
    opts.customRules.some(
      (r) => !r.include || matchesPathPattern(norm, r.include)
    ) &&
    opts.customRules.some((r) => Boolean(r.include))
  ) {
    const matchingCustom = opts.customRules.filter(
      (r) => r.include && matchesPathPattern(norm, r.include)
    );
    if (matchingCustom.length > 0) {
      return {
        scanned: true,
        findings: auditSourceText(content, norm, { ...opts, customRules: matchingCustom }),
      };
    }
  }

  return { scanned: false, findings: [] };
}

function buildReport(
  findings: AuditFinding[],
  opts: NormalizedAuditOptions,
  scope: string,
  filesScanned: number,
  startMs: number
): AuditReport {
  const summary: AuditSummary = {
    total: findings.length,
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    inDiff: 0,
    byPack: {},
    byRule: {},
  };

  for (const f of findings) {
    if (f.severity === 'CRITICAL') summary.critical++;
    else if (f.severity === 'HIGH') summary.high++;
    else if (f.severity === 'MEDIUM') summary.medium++;
    else summary.low++;
    if (f.inDiff) summary.inDiff++;
    summary.byPack[f.pack] = (summary.byPack[f.pack] || 0) + 1;
    summary.byRule[f.ruleId] = (summary.byRule[f.ruleId] || 0) + 1;
  }

  const failingCount = findings.filter(
    (f) => SEVERITY_RANK[f.severity] >= SEVERITY_RANK[opts.failOnSeverity]
  ).length;

  const activeBuiltinCount = RULE_CATALOG.filter(
    (r) => opts.packs.has(r.pack) && !opts.disableRules.has(r.id)
  ).length;
  const activeCustomCount = opts.customRules.filter(
    (r) => !opts.disableRules.has(r.id)
  ).length;

  return {
    ok: failingCount === 0,
    exitCode: failingCount > 0 ? 1 : 0,
    mode: opts.mode,
    scope,
    cwd: opts.cwd,
    filesScanned,
    rulesChecked: activeBuiltinCount + activeCustomCount,
    elapsedMs: Math.max(1, Date.now() - startMs),
    summary,
    findings,
  };
}

function isLineNearDiffHunks(line: number, addedLines: Set<number> | 'all'): boolean {
  if (addedLines === 'all') return true;
  if (addedLines.has(line)) return true;
  for (const ln of addedLines) {
    if (Math.abs(ln - line) <= 2) return true;
  }
  return false;
}

/**
 * Audit a single file on disk using auto-detected or provided options.
 */
export async function auditFile(
  filePath: string,
  options: AuditOptions = {}
): Promise<AuditFinding[]> {
  const cwd = path.resolve(options.cwd || process.cwd());
  const fileCfg = await loadAuditConfig(cwd, options.configPath);
  const opts = normalizeOptions({ ...options, cwd }, fileCfg);
  const abs = path.resolve(cwd, filePath);
  if (!fs.existsSync(abs)) return [];
  const rel = path.relative(cwd, abs).replace(/\\/g, '/');
  const content = fs.readFileSync(abs, 'utf8');
  return routeFileAudit(rel, content, opts).findings;
}

/**
 * Audit a unified git/PR diff string in memory (applying hunks against local
 * base files when present, or scanning reconstructed snippets when standalone).
 */
export async function auditDiff(
  diffText: string,
  options: AuditOptions & { badge?: string; scope?: string } = {}
): Promise<AuditReport> {
  const startMs = Date.now();
  const cwd = path.resolve(options.cwd || process.cwd());
  const fileCfg = await loadAuditConfig(cwd, options.configPath);
  const opts = normalizeOptions({ ...options, cwd, mode: options.mode || 'diff' }, fileCfg);

  const parsedFiles = parseUnifiedDiff(diffText);
  const findings: AuditFinding[] = [];
  let filesScanned = 0;
  const badge = options.badge || 'NEW IN DIFF';

  for (const [relPath, fileDiff] of parsedFiles.entries()) {
    if (isExcludedRelPath(relPath, opts)) continue;
    const diskPath = path.join(cwd, relPath);
    const baseContent = fs.existsSync(diskPath) ? fs.readFileSync(diskPath, 'utf8') : '';
    const { content: patchedContent } = applyUnifiedDiffToContent(baseContent, fileDiff);
    const res = routeFileAudit(relPath, patchedContent, opts);
    if (!res.scanned) continue;
    filesScanned++;

    for (const f of res.findings) {
      if (
        f.ruleId === 'supply-chain/postinstall-script' ||
        isLineNearDiffHunks(f.line, fileDiff.addedLines)
      ) {
        findings.push({ ...f, inDiff: true, badge });
      }
    }
  }

  return buildReport(
    findings,
    opts,
    options.scope || 'unified diff',
    filesScanned,
    startMs
  );
}

/**
 * Fetch a GitHub Pull Request diff via `gh pr diff` and audit all modified
 * files in memory without checking out untrusted PR code.
 */
export async function auditGitHubPR(
  prNumber: number | string,
  options: AuditOptions = {}
): Promise<AuditReport> {
  const cwd = path.resolve(options.cwd || process.cwd());
  const diffText = fetchGitHubPrDiff(prNumber, { cwd, repo: options.repo });
  const label = options.repo ? `${options.repo}#${prNumber}` : `PR #${prNumber}`;
  return auditDiff(diffText, {
    ...options,
    cwd,
    mode: 'pr',
    pr: prNumber,
    badge: label,
    scope: `GitHub ${label} (in-memory AST diff audit)`,
  });
}

/**
 * Audit a full project directory, staged git index, local commits/changes, or GitHub PR.
 */
export async function auditProject(options: AuditOptions = {}): Promise<AuditReport> {
  const startMs = Date.now();
  const cwd = path.resolve(options.cwd || process.cwd());
  const fileCfg = await loadAuditConfig(cwd, options.configPath);
  const opts = normalizeOptions({ ...options, cwd }, fileCfg);

  if (opts.mode === 'pr') {
    if (opts.pr === undefined || opts.pr === null || String(opts.pr).trim() === '') {
      throw new Error('Missing PR number for mode "pr". Pass `{ pr: <number> }` or `--pr <number>`.');
    }
    return auditGitHubPR(opts.pr, options);
  }

  if (opts.mode === 'staged' || opts.mode === 'changed' || opts.mode === 'diff') {
    let diffMap: Map<string, FileDiff>;
    let scope: string;

    if (opts.mode === 'staged') {
      scope = 'staged git changes (--staged)';
      diffMap = parseUnifiedDiff(tryGitOutput(cwd, ['diff', '--cached', '-U0']));
    } else if (opts.mode === 'diff' && opts.diffRef) {
      scope = `changes since ${opts.diffRef}`;
      diffMap = parseUnifiedDiff(tryGitOutput(cwd, ['diff', '-U0', opts.diffRef]));
    } else {
      scope = 'local commits & working tree changes (--changed)';
      diffMap = collectLocalCommitAndWorkingDiff(cwd);
      if (diffMap.size === 0) {
        scope = 'latest commit (HEAD~1..HEAD)';
        diffMap = parseUnifiedDiff(tryGitOutput(cwd, ['diff', '-U0', 'HEAD~1', 'HEAD']));
      }
    }

    const findings: AuditFinding[] = [];
    let filesScanned = 0;

    for (const [relPath, fileDiff] of diffMap.entries()) {
      if (isExcludedRelPath(relPath, opts)) continue;
      const fullPath = path.join(cwd, relPath);
      if (!fs.existsSync(fullPath)) continue;
      const content = fs.readFileSync(fullPath, 'utf8');
      const res = routeFileAudit(relPath, content, opts);
      if (!res.scanned) continue;
      filesScanned++;

      for (const f of res.findings) {
        if (
          f.ruleId === 'supply-chain/postinstall-script' ||
          isLineNearDiffHunks(f.line, fileDiff.addedLines)
        ) {
          findings.push({ ...f, inDiff: true, badge: 'NEW IN DIFF' });
        }
      }
    }

    return buildReport(findings, opts, scope, filesScanned, startMs);
  }

  // Full directory scan
  const findings: AuditFinding[] = [];
  const visitedFiles = new Set<string>();
  let filesScanned = 0;

  const visitPath = (absTarget: string) => {
    if (!fs.existsSync(absTarget)) return;
    const stat = fs.statSync(absTarget);

    if (stat.isDirectory()) {
      const entries = fs.readdirSync(absTarget, { withFileTypes: true });
      for (const entry of entries) {
        if (entry.isDirectory()) {
          if (opts.excludeDirs.has(entry.name)) continue;
          visitPath(path.join(absTarget, entry.name));
        } else if (entry.isFile()) {
          visitPath(path.join(absTarget, entry.name));
        }
      }
      return;
    }

    if (!stat.isFile()) return;
    const relPath = path.relative(cwd, absTarget).replace(/\\/g, '/');
    if (visitedFiles.has(relPath)) return;
    visitedFiles.add(relPath);

    // Skip root package.json lifecycle check when scanning an entire workspace root unless explicitly included
    if (relPath === 'package.json' && opts.include && !opts.include.includes('package.json')) {
      return;
    }

    const content = fs.readFileSync(absTarget, 'utf8');
    const res = routeFileAudit(relPath, content, opts);
    if (res.scanned) {
      filesScanned++;
      findings.push(...res.findings);
    }
  };

  if (opts.include && opts.include.length > 0) {
    for (const target of opts.include) {
      visitPath(path.resolve(cwd, target));
    }
    // Always include `.github/workflows` when `actions` pack is enabled unless explicitly excluded
    if (opts.packs.has('actions')) {
      visitPath(path.join(cwd, '.github', 'workflows'));
    }
  } else {
    visitPath(cwd);
  }

  const localDiffMap = collectLocalCommitAndWorkingDiff(cwd);
  for (const f of findings) {
    const diffEntry = localDiffMap.get(f.file);
    if (diffEntry && isLineNearDiffHunks(f.line, diffEntry.addedLines)) {
      f.inDiff = true;
      f.badge = 'IN LOCAL COMMIT/DIFF';
    }
  }

  const scope =
    opts.include && opts.include.length > 0
      ? opts.include.join(', ')
      : path.basename(cwd) || cwd;

  return buildReport(findings, opts, scope, filesScanned, startMs);
}

export default auditProject;
