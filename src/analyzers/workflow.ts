/**
 * lite-audit : GitHub Actions Workflow Security Analyzer
 */

import { isRuleEnabledForFile, normalizeOptions, type NormalizedAuditOptions } from '../config.js';
import { RULE_MAP } from '../rules.js';
import { hasInlineIgnore } from './source.js';
import type { AuditFinding, AuditOptions } from '../types.js';

const UNTRUSTED_GH_EXPRESSIONS =
  /\$\{\{\s*github\.event\.(?:issue\.title|issue\.body|pull_request\.title|pull_request\.body|pull_request\.head\.ref|pull_request\.head\.label|comment\.body|review\.body|head_commit\.message|commits\[[^\]]+\]\.message|discussion\.title|discussion\.body)\s*\}\}/g;

export function auditWorkflowText(
  content: string,
  relPath = '.github/workflows/ci.yml',
  options?: AuditOptions | NormalizedAuditOptions
): AuditFinding[] {
  const opts =
    options && 'excludeDirs' in options && options.excludeDirs instanceof Set
      ? (options as NormalizedAuditOptions)
      : normalizeOptions(options as AuditOptions);

  const ruleCheck = isRuleEnabledForFile('ci/workflow-security', relPath, opts);
  if (!ruleCheck.enabled) return [];

  const findings: AuditFinding[] = [];
  const lines = content.split('\n');
  const ruleMeta = RULE_MAP.get('ci/workflow-security')!;

  // 1. Overly broad `permissions: write-all`
  lines.forEach((rawLine, idx) => {
    const line = rawLine.trim();
    if (line.startsWith('#') || hasInlineIgnore(lines, idx + 1, 'ci/workflow-security')) return;
    if (/^permissions:\s*write-all\b/.test(line)) {
      findings.push({
        ruleId: 'ci/workflow-security',
        pack: 'actions',
        cwe: ruleMeta.cwe,
        name: 'Overly broad GitHub Actions permission (write-all)',
        severity: 'HIGH',
        file: relPath,
        line: idx + 1,
        code: line.slice(0, 110),
        fix: 'Grant least-privilege explicit permissions (e.g. `contents: read`) per workflow or job.',
      });
    }
  });

  // 2. `pull_request_target` + untrusted PR head checkout
  if (/\bpull_request_target\b/.test(content)) {
    lines.forEach((rawLine, idx) => {
      if (
        /github\.event\.pull_request\.head\.(?:sha|ref)/.test(rawLine) &&
        !rawLine.trim().startsWith('#') &&
        !hasInlineIgnore(lines, idx + 1, 'ci/workflow-security')
      ) {
        findings.push({
          ruleId: 'ci/workflow-security',
          pack: 'actions',
          cwe: ruleMeta.cwe,
          name: 'Unsafe checkout of untrusted PR head inside pull_request_target workflow',
          severity: ruleCheck.severity,
          file: relPath,
          line: idx + 1,
          code: rawLine.trim().slice(0, 110),
          fix: 'Checking out PR head code in `pull_request_target` exposes repository secrets to untrusted forks.',
        });
      }
    });
  }

  // 3. Untrusted GitHub event expressions interpolated directly into `run:` scripts
  UNTRUSTED_GH_EXPRESSIONS.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = UNTRUSTED_GH_EXPRESSIONS.exec(content)) !== null) {
    const lineNum = content.slice(0, m.index).split('\n').length;
    const rawLine = lines[lineNum - 1] || '';
    const line = rawLine.trim();
    if (line.startsWith('#') || hasInlineIgnore(lines, lineNum, 'ci/workflow-security')) continue;
    // Safe when bound as a YAML `env:` key (`PR_TITLE: ${{ github.event.pull_request.title }}`)
    if (/^\s*[A-Z_][A-Z0-9_]*\s*:\s*['"]?\$\{\{/.test(rawLine)) continue;
    findings.push({
      ruleId: 'ci/workflow-security',
      pack: 'actions',
      cwe: ruleMeta.cwe,
      name: 'Untrusted GitHub event expression interpolated in workflow script',
      severity: ruleCheck.severity,
      file: relPath,
      line: lineNum,
      code: line.slice(0, 110),
      fix: 'Bind untrusted event fields via `env:` instead of interpolating `${{ ... }}` directly into `run:` scripts.',
    });
  }

  return findings;
}
