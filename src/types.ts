/**
 * lite-audit : Public TypeScript API Contracts
 */

export type Severity = 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';

export type RulePack =
  | 'codeql'
  | 'secrets'
  | 'privacy'
  | 'supply-chain'
  | 'actions'
  | 'custom';

export type AuditMode = 'full' | 'changed' | 'staged' | 'diff' | 'pr';

export interface RuleDefinition {
  id: string;
  name: string;
  pack: RulePack;
  severity: Severity;
  cwe?: string;
  cvss?: string;
  description: string;
  fix: string;
}

export interface RuleCheckContext {
  /** File path relative to project root (POSIX slashes). */
  file: string;
  /** File extension including leading dot (e.g. ".ts", ".yml"). */
  ext: string;
  /** Raw UTF-8 file contents. */
  content: string;
  /** Split lines array (0-indexed). */
  lines: string[];
  /** Parsed Babel/ESTree AST File node when the file is JS/TS/EJS, otherwise null. */
  ast: any | null;
}

export interface CustomRuleMatch {
  line: number;
  column?: number;
  code?: string;
  name?: string;
  fix?: string;
}

export interface CustomRule {
  id: string;
  name: string;
  severity: Severity;
  pack?: RulePack;
  cwe?: string;
  description?: string;
  fix: string;
  /** Optional regex/string matcher applied across matching files. */
  pattern?: RegExp | string;
  /** Optional path filters (substrings or RegExps) controlling which files this rule scans. */
  include?: Array<string | RegExp>;
  /** Optional path filters (substrings or RegExps) excluded from this rule. */
  exclude?: Array<string | RegExp>;
  /** Optional line/context predicate when `pattern` matches. Return false to skip. */
  filter?: (match: {
    line: string;
    lineNumber: number;
    prevLine: string;
    file: string;
    content: string;
  }) => boolean;
  /** Optional full programmatic/AST check callback. */
  check?: (ctx: RuleCheckContext) => CustomRuleMatch[];
}

export interface RuleOverride {
  enabled?: boolean;
  severity?: Severity;
  exclude?: Array<string | RegExp>;
}

export interface LiteAuditConfig {
  /** Explicit subdirectories or files relative to `cwd` to scan in full mode. */
  include?: string[];
  /** Directory names skipped anywhere in traversal (merged with built-in defaults). */
  excludeDirs?: string[];
  /** File path patterns (substring or RegExp) skipped globally. */
  exclude?: Array<string | RegExp>;
  /** Enabled rule packs (defaults to all built-in packs). */
  packs?: RulePack[];
  /** Rule IDs to disable globally. */
  disableRules?: string[];
  /** Per-rule severity or file exclusion overrides. */
  ruleOverrides?: Record<string, RuleOverride>;
  /** Minimum severity included in findings (default: 'LOW'). */
  minSeverity?: Severity;
  /** Minimum severity that causes a non-zero exit code / `ok: false` (default: 'LOW'). */
  failOnSeverity?: Severity;
  /** Additional HTML sanitizer/escaper function names trusted at DOM XSS sinks. */
  safeHtmlHelpers?: string[];
  /** Additional variable names trusted at DOM XSS sinks. */
  safeHtmlIdentifiers?: string[];
  /** Validator identifiers trusted to guard shell spawns (e.g. package name regexes). */
  safeShellValidators?: string[];
  /** Relative path prefixes or RegExps permitted to reference analytics/telemetry SDKs. */
  allowedTelemetryPaths?: Array<string | RegExp>;
  /** Package manifest paths or package names allowed to define install lifecycle hooks. */
  allowedLifecyclePackages?: string[];
  /** Analyze `<% ... %>` JavaScript blocks inside `.ejs` templates (default: true). */
  allowTemplates?: boolean;
  /** Project-specific custom rules created via `defineRule()`. */
  customRules?: CustomRule[];
}

export interface AuditOptions extends LiteAuditConfig {
  /** Root directory to scan (default: `process.cwd()`). */
  cwd?: string;
  /** Optional explicit config file path (auto-detected when omitted). */
  configPath?: string | false;
  /** Scan mode: 'full' (default), 'changed', 'staged', 'diff', or 'pr'. */
  mode?: AuditMode;
  /** Base git ref when `mode` is 'diff' (e.g. 'origin/main' or 'HEAD~1'). */
  diffRef?: string;
  /** Pull request number when `mode` is 'pr'. */
  pr?: number | string;
  /** Optional GitHub `owner/repo` slug when auditing a remote PR via `gh pr diff`. */
  repo?: string;
}

export interface AuditFinding {
  ruleId: string;
  pack: RulePack;
  cwe?: string;
  name: string;
  severity: Severity;
  file: string;
  line: number;
  column?: number;
  code: string;
  fix: string;
  inDiff?: boolean;
  badge?: string;
}

export interface AuditSummary {
  total: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  inDiff: number;
  byPack: Record<string, number>;
  byRule: Record<string, number>;
}

export interface AuditReport {
  ok: boolean;
  exitCode: number;
  mode: AuditMode;
  scope: string;
  cwd: string;
  filesScanned: number;
  rulesChecked: number;
  elapsedMs: number;
  summary: AuditSummary;
  findings: AuditFinding[];
}

export interface DiffHunkLine {
  type: '+' | '-' | ' ';
  text: string;
}

export interface DiffHunk {
  oldStart: number;
  oldCount: number;
  newStart: number;
  newCount: number;
  lines: DiffHunkLine[];
}

export interface FileDiff {
  relPath: string;
  hunks: DiffHunk[];
  addedLines: Set<number> | 'all';
  addedSourceLines: Array<{ lineNumber: number; text: string }>;
}
