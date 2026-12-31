/**
 * lite-audit : Lightweight Zero-Dependency Polyglot Security & Secret Analyzer
 *
 * Covers Rust, Python, Go, Swift, Shell, Ruby, PHP, and Java with universal
 * hardcoded-secret scanning plus focused CodeQL-aligned vulnerability rules,
 * keeping execution in milliseconds with zero external language toolchains.
 */

import path from 'node:path';
import {
  isRuleEnabledForFile,
  matchesPathPattern,
  normalizeOptions,
  type NormalizedAuditOptions,
} from '../config.js';
import { RULE_MAP } from '../rules.js';
import type { AuditFinding, AuditOptions } from '../types.js';
import { hasInlineIgnore } from './source.js';

export const POLYGLOT_EXTENSIONS = new Set([
  '.rs',
  '.py',
  '.go',
  '.swift',
  '.sh',
  '.bash',
  '.zsh',
  '.rb',
  '.php',
  '.java',
]);

const SECRET_RE =
  /(?:AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,}|sk-(?:live|proj|ant)-[A-Za-z0-9_-]{20,}|sk-[A-Za-z0-9]{32,}|npm_[A-Za-z0-9]{24,}|xox[baprs]-[A-Za-z0-9-]{20,}|AIza[0-9A-Za-z_-]{35}|-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----)/g;

const RUST_SENSITIVE_IDENT_RE =
  /\b(?:[a-z_][a-z0-9_]*\.)?(?:password|passwd|secret|api_key|apikey|bot_token|private_key|access_token|auth_token|refresh_token|client_secret|bearer_token|session_secret|user_name|username|credit_card|ssn)\b/i;

const RUST_LOG_CALL_RE =
  /\b(?:e?println!|e?print!|(?:log|tracing)::(?:error|warn|info|debug|trace)!)\s*\(/;

const SAFE_HTTP_HOST_RE =
  /^http:\/\/(?:localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\]|example\.(?:com|org|net)|(?:www\.)?w3\.org|schema\.org|schemas\.)/i;

function isCommentLine(trimmed: string, ext: string): boolean {
  if (!trimmed) return true;
  if (ext === '.py' || ext === '.sh' || ext === '.bash' || ext === '.zsh' || ext === '.rb') {
    return trimmed.startsWith('#');
  }
  return (
    trimmed.startsWith('//') ||
    trimmed.startsWith('*') ||
    trimmed.startsWith('/*') ||
    trimmed.startsWith('#')
  );
}

/**
 * Strip double-quoted string literals (preserving escaped quotes) so identifier checks
 * inspect code arguments rather than static prompt/log wording.
 */
function stripDoubleQuotedStrings(line: string): string {
  let out = '';
  let inStr = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (inStr) {
      if (ch === '\\') {
        i++;
        continue;
      }
      if (ch === '"') {
        inStr = false;
        out += '""';
      }
      continue;
    }
    if (ch === '"') {
      inStr = true;
      continue;
    }
    out += ch;
  }
  return out;
}

/**
 * Audit a non-JS/TS source file (Rust, Python, Go, Swift, Shell, etc.).
 */
export function auditPolyglotText(
  content: string,
  relPath: string,
  options?: AuditOptions | NormalizedAuditOptions
): AuditFinding[] {
  const opts =
    options && 'excludeDirs' in options && options.excludeDirs instanceof Set
      ? (options as NormalizedAuditOptions)
      : normalizeOptions(options as AuditOptions);

  const normPath = relPath.replace(/\\/g, '/');
  if (opts.exclude.length > 0 && matchesPathPattern(normPath, opts.exclude)) {
    return [];
  }

  const ext = path.extname(normPath).toLowerCase();
  const lines = content.split('\n');
  const findings: AuditFinding[] = [];

  const pushFinding = (
    ruleId: string,
    lineNumber: number,
    customName?: string,
    customFix?: string
  ) => {
    const check = isRuleEnabledForFile(ruleId, normPath, opts);
    if (!check.enabled) return;
    if (hasInlineIgnore(lines, lineNumber, ruleId)) return;
    if (findings.some((f) => f.ruleId === ruleId && f.line === lineNumber)) return;
    const meta = RULE_MAP.get(ruleId);
    findings.push({
      ruleId,
      pack: meta?.pack || 'codeql',
      cwe: meta?.cwe,
      name: customName || meta?.name || ruleId,
      severity: check.severity,
      file: normPath,
      line: lineNumber,
      code: (lines[lineNumber - 1] || '').trim().slice(0, 110),
      fix: customFix || meta?.fix || '',
    });
  };

  // 1. Universal hardcoded secret scanning across all supported languages
  if (isRuleEnabledForFile('js/hardcoded-credentials', normPath, opts).enabled) {
    SECRET_RE.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = SECRET_RE.exec(content)) !== null) {
      const lineNum = content.slice(0, m.index).split('\n').length;
      const trimmed = (lines[lineNum - 1] || '').trim();
      if (isCommentLine(trimmed, ext)) continue;
      pushFinding('js/hardcoded-credentials', lineNum);
    }
  }

  // 2. Rust security rules
  if (ext === '.rs') {
    for (let i = 0; i < lines.length; i++) {
      const raw = lines[i];
      const trimmed = raw.trim();
      if (isCommentLine(trimmed, ext)) continue;
      const lineNum = i + 1;

      // A. rust/cleartext-logging
      if (RUST_LOG_CALL_RE.test(raw)) {
        // Inspect the full macro invocation (up to 3 lines for multi-line println!)
        const snippet = lines.slice(i, Math.min(lines.length, i + 3)).join(' ');
        const openIdx = snippet.indexOf('(');
        if (openIdx !== -1) {
          const argsPart = snippet.slice(openIdx + 1);
          const stripped = stripDoubleQuotedStrings(argsPart);
          const commaIdx = stripped.indexOf(',');
          // Check either explicit args after format string comma, or inline `{secret}` inside format string
          const hasArgSecret =
            commaIdx !== -1 && RUST_SENSITIVE_IDENT_RE.test(stripped.slice(commaIdx + 1));
          const hasInlineFmtSecret =
            /\{[a-z_][a-z0-9_.]*(?::[^}]*)?\}/i.test(argsPart) &&
            Array.from(argsPart.matchAll(/\{([a-z_][a-z0-9_.]*)(?::[^}]*)?\}/gi)).some((mm) =>
              RUST_SENSITIVE_IDENT_RE.test(mm[1])
            );
          if (hasArgSecret || hasInlineFmtSecret) {
            pushFinding('rust/cleartext-logging', lineNum);
          }
        }
      }

      // B. rust/cleartext-transmission
      if (/\b(?:reqwest::(?:get|Client)|ureq::(?:get|post|put|delete)|hyper::|\.(?:get|post|put|delete|patch))\s*\(/.test(raw)) {
        const httpMatches = raw.match(/http:\/\/[^\s"'`<>]+/gi) || [];
        for (const url of httpMatches) {
          if (!SAFE_HTTP_HOST_RE.test(url)) {
            pushFinding('rust/cleartext-transmission', lineNum);
            break;
          }
        }
      }

      // C. rust/shell-command-injection
      if (/Command::new\(\s*"(?:\/bin\/)?(?:sh|bash|zsh|cmd|cmd\.exe)"\s*\)/.test(raw)) {
        // Inspect only the Command::new(...) call chain up to the statement/block boundary (`;` or `{`)
        const cmdIdx = raw.indexOf('Command::new');
        let chainText = raw.slice(cmdIdx);
        for (let k = i + 1; k < Math.min(lines.length, i + 6); k++) {
          if (/[;{]/.test(chainText)) break;
          chainText += ' ' + lines[k];
        }
        const boundaryIdx = chainText.search(/[;{]/);
        if (boundaryIdx !== -1) chainText = chainText.slice(0, boundaryIdx);
        const hasShellExecFlag = /"(?:-c|\/C|\/c)"/.test(chainText);
        const hasDynamicFormat = /\bformat!\s*\(/.test(chainText);
        if (hasShellExecFlag && hasDynamicFormat) {
          pushFinding('rust/shell-command-injection', lineNum);
        }
      }
    }
  }

  // 3. Python security rules
  if (ext === '.py') {
    for (let i = 0; i < lines.length; i++) {
      const raw = lines[i];
      const trimmed = raw.trim();
      if (isCommentLine(trimmed, ext)) continue;
      const lineNum = i + 1;

      // A. py/code-injection
      if (/(?:^|[^.\w])(?:eval|exec)\s*\(\s*(?!['"`][^'"`]*['"`]\s*\))/.test(raw)) {
        pushFinding('py/code-injection', lineNum);
      } else if (/\bpickle\.loads?\s*\(/.test(raw)) {
        pushFinding(
          'py/code-injection',
          lineNum,
          'Unsafe deserialisation via pickle.load()/loads()',
          'Use JSON or another safe structured format instead of untrusted pickle data.'
        );
      } else if (/\byaml\.load\s*\(/.test(raw)) {
        const windowText = lines.slice(i, Math.min(lines.length, i + 3)).join(' ');
        if (!/(?:SafeLoader|CSafeLoader|BaseLoader)/.test(windowText)) {
          pushFinding(
            'py/code-injection',
            lineNum,
            'Unsafe YAML deserialisation via yaml.load() without SafeLoader',
            'Use `yaml.safe_load()` or pass `Loader=yaml.SafeLoader`.'
          );
        }
      }

      // B. py/shell-command-injection
      if (/\bos\.system\s*\(\s*(?!['"][^'"{}]*['"]\s*\))/.test(raw)) {
        pushFinding('py/shell-command-injection', lineNum);
      } else if (/\bsubprocess\.(?:run|Popen|call|check_call|check_output)\s*\(/.test(raw)) {
        const windowText = lines.slice(i, Math.min(lines.length, i + 4)).join(' ');
        if (/\bshell\s*=\s*True\b/.test(windowText)) {
          const isStaticSingleArg =
            /\bsubprocess\.(?:run|Popen|call|check_call|check_output)\s*\(\s*(?:r?['"][^'"{}]*['"])\s*,/.test(
              windowText
            );
          if (!isStaticSingleArg) {
            pushFinding('py/shell-command-injection', lineNum);
          }
        }
      }
    }
  }

  // 4. Shell script security rules
  if (ext === '.sh' || ext === '.bash' || ext === '.zsh') {
    for (let i = 0; i < lines.length; i++) {
      const raw = lines[i];
      const trimmed = raw.trim();
      if (isCommentLine(trimmed, ext)) continue;
      const lineNum = i + 1;

      if (/\b(?:curl|wget)\b[^|]*\|\s*(?:sudo\s+)?(?:\/(?:usr\/)?bin\/)?(?:sh|bash|zsh)\b/.test(raw)) {
        pushFinding('sh/remote-code-pipe', lineNum);
      }
    }
  }

  return findings;
}
