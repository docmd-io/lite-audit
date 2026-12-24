/**
 * lite-audit : GitHub Actions Workflow Security Analyzer
 */

import { isRuleEnabledForFile, normalizeOptions, type NormalizedAuditOptions } from '../config.js';
import { RULE_MAP } from '../rules.js';
import { hasInlineIgnore } from './source.js';
import type { AuditFinding, AuditOptions } from '../types.js';

const UNTRUSTED_GH_EXPRESSIONS =
  /\$\{\{\s*(?:github\.head_ref|github\.event\.(?:issue\.title|issue\.body|pull_request\.title|pull_request\.body|pull_request\.head\.ref|pull_request\.head\.label|pull_request\.head\.repo\.default_branch|comment\.body|review\.body|review_comment\.body|head_commit\.message|commits\[[^\]]+\]\.message|discussion\.title|discussion\.body|workflow_run\.head_branch|workflow_run\.head_commit\.message|workflow_run\.display_title|pages\[[^\]]+\]\.page_name))\s*\}\}/g;

type PrivilegedTrigger = 'pull_request_target' | 'workflow_run' | 'issue_comment';

const PRIVILEGED_TRIGGERS: readonly PrivilegedTrigger[] = [
  'pull_request_target',
  'workflow_run',
  'issue_comment',
];

function stripYamlComment(line: string): string {
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (ch === "'" && !inDouble) inSingle = !inSingle;
    else if (ch === '"' && !inSingle) inDouble = !inDouble;
    else if (ch === '#' && !inSingle && !inDouble && (i === 0 || line[i - 1] === ' ' || line[i - 1] === '\t')) {
      return line.slice(0, i);
    }
  }
  return line;
}

function getIndent(line: string): number {
  let count = 0;
  while (count < line.length && (line[count] === ' ' || line[count] === '\t')) count++;
  return count;
}

/**
 * Parse top-level `on:` trigger declarations without matching prose or comments.
 */
function detectPrivilegedTriggers(lines: string[]): Set<PrivilegedTrigger> {
  const found = new Set<PrivilegedTrigger>();
  let inOnBlock = false;
  let onIndent = 0;

  for (const rawLine of lines) {
    const clean = stripYamlComment(rawLine);
    const trimmed = clean.trim();
    if (!trimmed) continue;

    const indent = getIndent(clean);

    // Top-level `on:` (also handles quoted `"on":` / `'on':`)
    const onMatch = /^(?:['"]?on['"]?)\s*:(.*)$/.exec(trimmed);
    if (indent === 0 && onMatch) {
      const rest = onMatch[1].trim();
      if (rest) {
        for (const trig of PRIVILEGED_TRIGGERS) {
          if (new RegExp(`\\b${trig}\\b`).test(rest)) found.add(trig);
        }
        inOnBlock = false;
      } else {
        inOnBlock = true;
        onIndent = indent;
      }
      continue;
    }

    if (inOnBlock) {
      if (indent <= onIndent) {
        inOnBlock = false;
        continue;
      }
      for (const trig of PRIVILEGED_TRIGGERS) {
        if (new RegExp(`^(?:-\\s*)?['"]?${trig}['"]?(?:\\s*:|\\s*$)`).test(trimmed)) {
          found.add(trig);
        }
      }
    }
  }

  return found;
}

function matchUntrustedCheckoutRef(
  line: string,
  triggers: Set<PrivilegedTrigger>
): { trigger: PrivilegedTrigger; detail: string } | null {
  if (triggers.has('pull_request_target')) {
    if (
      /github\.event\.pull_request\.head\.(?:sha|ref|repo\b)/.test(line) ||
      /\bgithub\.head_ref\b/.test(line) ||
      (/refs\/pull\//.test(line) && /github\.event\.(?:pull_request\.)?number\b/.test(line))
    ) {
      return {
        trigger: 'pull_request_target',
        detail: 'Checking out PR head code in `pull_request_target` exposes repository secrets to untrusted forks.',
      };
    }
  }

  if (triggers.has('workflow_run')) {
    if (
      /github\.event\.workflow_run\.(?:head_sha|head_branch|head_repository\b|pull_requests\b)/.test(line) ||
      /\bgithub\.head_ref\b/.test(line)
    ) {
      return {
        trigger: 'workflow_run',
        detail:
          'Checking out an untrusted `workflow_run` head commit or branch executes attacker-controlled code with write/publish permissions. Trigger directly on `release`/`push` or inspect artifacts without executing checked-out code.',
      };
    }
  }

  if (triggers.has('issue_comment')) {
    if (
      (/refs\/pull\//.test(line) && /github\.event\.issue\.number\b/.test(line)) ||
      /github\.event\.(?:issue|comment)\./.test(line)
    ) {
      return {
        trigger: 'issue_comment',
        detail:
          'Checking out a PR ref inside an `issue_comment` workflow runs untrusted fork code with repository write permissions and secrets.',
      };
    }
  }

  return null;
}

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
  const flaggedCheckoutLines = new Set<number>();

  // 1. Overly broad `permissions: write-all`
  lines.forEach((rawLine, idx) => {
    const line = stripYamlComment(rawLine).trim();
    if (!line || hasInlineIgnore(lines, idx + 1, 'ci/workflow-security')) return;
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

  // 2. Privileged workflow trigger (`pull_request_target`, `workflow_run`, `issue_comment`)
  //    combined with untrusted checkout (`actions/checkout` ref/repository or `git checkout/fetch`)
  const privilegedTriggers = detectPrivilegedTriggers(lines);
  if (privilegedTriggers.size > 0) {
    let inCheckoutStep = false;
    let checkoutStepIndent = -1;
    let inCheckoutRefBlock = false;
    let checkoutRefIndent = -1;

    lines.forEach((rawLine, idx) => {
      const clean = stripYamlComment(rawLine);
      const trimmed = clean.trim();
      if (!trimmed) return;

      const indent = getIndent(clean);
      const lineNum = idx + 1;

      if (inCheckoutRefBlock && indent <= checkoutRefIndent) {
        inCheckoutRefBlock = false;
        checkoutRefIndent = -1;
      }

      // Track whether we are currently inside an `actions/checkout` step
      if (trimmed.startsWith('- ')) {
        inCheckoutRefBlock = false;
        checkoutRefIndent = -1;
        if (/^-\s*uses\s*:\s*['"]?actions\/checkout@/.test(trimmed)) {
          inCheckoutStep = true;
          checkoutStepIndent = indent;
        } else if (indent <= checkoutStepIndent || checkoutStepIndent === -1) {
          inCheckoutStep = false;
          checkoutStepIndent = -1;
        }
      } else if (/^uses\s*:\s*['"]?actions\/checkout@/.test(trimmed)) {
        inCheckoutStep = true;
        if (checkoutStepIndent === -1) checkoutStepIndent = Math.max(0, indent - 2);
      } else if (inCheckoutStep && indent <= checkoutStepIndent) {
        inCheckoutStep = false;
        checkoutStepIndent = -1;
      }

      if (inCheckoutStep && /^(?:ref|repository)\s*:\s*[>|][-+]?\s*$/.test(trimmed)) {
        inCheckoutRefBlock = true;
        checkoutRefIndent = indent;
        return;
      }

      if (hasInlineIgnore(lines, lineNum, 'ci/workflow-security')) return;

      const isCheckoutParam =
        inCheckoutRefBlock || (inCheckoutStep && /^(?:ref|repository)\s*:/.test(trimmed));
      const isRawGitCheckout = /\bgit\s+(?:checkout|fetch|pull)\b/.test(trimmed);
      if (!isCheckoutParam && !isRawGitCheckout) return;

      const hit = matchUntrustedCheckoutRef(trimmed, privilegedTriggers);
      if (hit) {
        flaggedCheckoutLines.add(lineNum);
        findings.push({
          ruleId: 'ci/workflow-security',
          pack: 'actions',
          cwe: 'CWE-829',
          name: `Unsafe untrusted checkout inside ${hit.trigger} workflow`,
          severity: ruleCheck.severity,
          file: relPath,
          line: lineNum,
          code: trimmed.slice(0, 110),
          fix: hit.detail,
        });
      }
    });
  }

  // 3. Untrusted GitHub event expressions interpolated directly into `run:` / `script:` blocks
  UNTRUSTED_GH_EXPRESSIONS.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = UNTRUSTED_GH_EXPRESSIONS.exec(content)) !== null) {
    const lineNum = content.slice(0, m.index).split('\n').length;
    if (flaggedCheckoutLines.has(lineNum)) continue;
    const rawLine = lines[lineNum - 1] || '';
    const line = stripYamlComment(rawLine).trim();
    if (!line || hasInlineIgnore(lines, lineNum, 'ci/workflow-security')) continue;
    // Safe when bound as a YAML `env:` key (`PR_TITLE: ${{ github.event.pull_request.title }}`)
    if (/^\s*[A-Z_][A-Z0-9_]*\s*:\s*['"]?\$\{\{/.test(rawLine)) continue;
    // Safe in YAML `if:` condition expressions (not shell interpolation)
    if (/^\s*if\s*:/.test(rawLine)) continue;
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
