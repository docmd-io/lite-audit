/**
 * lite-audit : Built-in Rule Catalog & Config Helpers
 */

import type {
  CustomRule,
  LiteAuditConfig,
  RuleDefinition,
  RulePack,
  Severity,
} from './types.js';

export const SEVERITY_RANK: Record<Severity, number> = {
  LOW: 1,
  MEDIUM: 2,
  HIGH: 3,
  CRITICAL: 4,
};

export const RULE_CATALOG: readonly RuleDefinition[] = [
  {
    id: 'js/bad-tag-filter',
    name: 'Incomplete HTML comment or script/style tag filter',
    pack: 'codeql',
    severity: 'HIGH',
    cwe: 'CWE-116',
    cvss: '7.5',
    description:
      'Detects HTML comment regexes missing `--!?>` and `<script>`/`<style>` tag filters missing case-insensitivity (`/i`) or closing tag attributes (`</script foo>`).',
    fix: 'Use `--!?>` for HTML comments and `<\\/(?:script|style)\\b[^>]*>` with the `i` flag for tag filters.',
  },
  {
    id: 'js/incomplete-multi-character-sanitization',
    name: 'Incomplete multi-character HTML or path stripping',
    pack: 'codeql',
    severity: 'HIGH',
    cwe: 'CWE-116',
    cvss: '7.5',
    description:
      'Detects single-pass `.replace()` stripping of multi-character sequences (`<!--`, `<script`, `../`, `on*=`) and chained regex HTML tag/event-handler sanitizers where nested tokens can reassemble.',
    fix: 'Use a linear token/index-based HTML stripper or DOM sanitizer instead of chained regex tag stripping, or loop simple token removals until convergence.',
  },
  {
    id: 'js/incomplete-sanitization',
    name: 'Non-global string .replace() or missing backslash escape',
    pack: 'codeql',
    severity: 'HIGH',
    cwe: 'CWE-116',
    cvss: '7.3',
    description:
      'Detects first-match-only `.replace("<", ...)` calls on security metacharacters and quote-escaping chains that omit escaping backslashes (`\\\\`).',
    fix: 'Use `.replaceAll()` or a `/g` regex, and always escape `\\` to `\\\\` before escaping quotes with backslashes.',
  },
  {
    id: 'js/double-escaping',
    name: 'Incorrect HTML entity escaping or unescaping order',
    pack: 'codeql',
    severity: 'HIGH',
    cwe: 'CWE-116',
    cvss: '7.3',
    description:
      'Detects unescaping `&amp;` before `&lt;`/`&gt;`/`&quot;` (allowing `&amp;lt;script&gt;` to decode into `<script>`) or escaping `&` after `<`/`>`.',
    fix: 'Decode HTML entities in a single `/&(amp|lt|gt|quot|#39);/g` map lookup, or unescape `&amp;` last and escape `&` first.',
  },
  {
    id: 'js/incomplete-html-attribute-sanitization',
    name: 'HTML attribute sanitizer omits attribute quote delimiter',
    pack: 'codeql',
    severity: 'MEDIUM',
    cwe: 'CWE-79',
    cvss: '6.1',
    description:
      'Detects expressions interpolated inside quoted HTML attributes (`attr="${x}"`) that escape `<`/`>` without escaping `"` or `\'`.',
    fix: 'Escape `"` (`&quot;`) and `\'` (`&#39;`) in addition to `&`, `<`, and `>` when interpolating values into HTML attributes.',
  },
  {
    id: 'js/incomplete-url-scheme-check',
    name: 'Incomplete URL scheme check omits data: or vbscript:',
    pack: 'codeql',
    severity: 'HIGH',
    cwe: 'CWE-79',
    cvss: '7.5',
    description:
      'Detects denylist checks against `javascript:` (via `.startsWith()`, `===`, or regex) that fail to also block `data:` and `vbscript:` schemes.',
    fix: 'Validate URLs against an explicit scheme allowlist (e.g. `/^(https?:|mailto:|\\/|#)/i`) instead of denylisting `javascript:`.',
  },
  {
    id: 'js/incomplete-url-substring-sanitization',
    name: 'Bypassable URL or hostname substring check',
    pack: 'codeql',
    severity: 'HIGH',
    cwe: 'CWE-20',
    cvss: '7.5',
    description:
      'Detects `.includes("example.com")`, `.indexOf()`, or unanchored `.startsWith()`/`.endsWith()` domain checks bypassable via `evil-example.com` or `evil.com/?example.com`.',
    fix: 'Parse with `new URL(input)` and check `url.hostname === "example.com" || url.hostname.endsWith(".example.com")`.',
  },
  {
    id: 'js/path-injection',
    name: 'Unvalidated user-controlled path passed to filesystem API',
    pack: 'codeql',
    severity: 'HIGH',
    cwe: 'CWE-22',
    cvss: '8.6',
    description:
      'Detects HTTP request inputs (`req.url`, `req.params`, `req.query`, `req.path`) flowing into Node.js `fs` operations without an explicit `startsWith(root + path.sep)` containment barrier.',
    fix: 'Resolve the candidate path via `path.resolve(root, rel)` and reject any path where `!resolved.startsWith(root + path.sep)` before calling `fs.realpath`, `fs.stat`, or `fs.readFile`.',
  },
  {
    id: 'js/shell-command-injection',
    name: 'Dynamic shell command string or unsafe shell spawn',
    pack: 'codeql',
    severity: 'CRITICAL',
    cwe: 'CWE-78',
    cvss: '9.8',
    description:
      'Detects interpolated commands passed to `child_process.exec`/`execSync` or `spawn`/`execFile` invoked with `shell: true` and unvalidated dynamic arguments.',
    fix: 'Use `execFileSync` or `spawn` with an explicit argument array and `shell: false` (default).',
  },
  {
    id: 'js/second-order-command-line-injection',
    name: 'Dynamic git argument without "--" end-of-options guard',
    pack: 'codeql',
    severity: 'HIGH',
    cwe: 'CWE-88',
    cvss: '8.8',
    description:
      'Detects untrusted refs, URLs, or paths passed to `git` subcommands where leading-hyphen values like `--upload-pack=...` execute arbitrary commands.',
    fix: 'Reject values starting with `-` or place `"--"` before positional arguments.',
  },
  {
    id: 'js/polynomial-redos',
    name: 'Polynomial or exponential ReDoS regular expression',
    pack: 'codeql',
    severity: 'HIGH',
    cwe: 'CWE-1333',
    cvss: '7.5',
    description:
      'Detects nested overlapping quantifiers (`(a+)+`) and unanchored trailing repetitions (`/-+$/`, `/\\/+$/`, `/^-+|-+$/g`) that backtrack quadratically or exponentially.',
    fix: 'Replace unanchored trailing repetitions with O(n) character trimming loops or `.trimEnd()`, and eliminate nested overlapping quantifiers.',
  },
  {
    id: 'js/code-injection',
    name: 'Dynamic code evaluation (eval / new Function / string timer)',
    pack: 'codeql',
    severity: 'CRITICAL',
    cwe: 'CWE-94',
    cvss: '9.8',
    description:
      'Detects `eval()`, `new Function()`, and string arguments passed to `setTimeout()`/`setInterval()`.',
    fix: 'Eliminate dynamic code execution; use structured data parsers or direct function callbacks.',
  },
  {
    id: 'js/xss-dom-sink',
    name: 'Unescaped dynamic value assigned to DOM HTML sink',
    pack: 'codeql',
    severity: 'HIGH',
    cwe: 'CWE-79',
    cvss: '7.2',
    description:
      'Detects dynamic unescaped expressions written to `.innerHTML`, `.outerHTML`, `.insertAdjacentHTML()`, or `document.write()`.',
    fix: 'Assign plain text via `textContent`, construct DOM nodes directly, or sanitize/escape every dynamic value.',
  },
  {
    id: 'js/xss-through-dom',
    name: 'DOM text or attribute reinterpreted as HTML without escaping',
    pack: 'codeql',
    severity: 'HIGH',
    cwe: 'CWE-79',
    cvss: '7.5',
    description:
      'Detects reading `.textContent`, `.value`, `getAttribute()`, `dataset`, or `location.search`/`hash` and writing it into an HTML sink unescaped.',
    fix: 'Escape DOM-sourced strings with `escapeHtml()` before inserting into HTML sinks, or use `textContent`.',
  },
  {
    id: 'js/xss-through-exception',
    name: 'Exception message or stack rendered as raw HTML',
    pack: 'codeql',
    severity: 'HIGH',
    cwe: 'CWE-79',
    cvss: '6.8',
    description:
      'Detects `err.message` or `err.stack` interpolated directly into DOM HTML sinks or HTTP HTML responses without escaping.',
    fix: 'Wrap `err.message` / `err.stack` in `escapeHtml()` before rendering into HTML.',
  },
  {
    id: 'js/reflected-xss',
    name: 'HTTP request input reflected into HTML response unescaped',
    pack: 'codeql',
    severity: 'HIGH',
    cwe: 'CWE-79',
    cvss: '8.2',
    description:
      'Detects `req.url`, `req.query`, `req.path`, or query parameters written directly into `res.end()`/`res.write()`/`res.send()` HTML payloads.',
    fix: 'HTML-escape all request paths, parameters, and headers before writing HTML responses.',
  },
  {
    id: 'js/server-side-unvalidated-url-redirection',
    name: 'Unvalidated server-side HTTP Location redirect target',
    pack: 'codeql',
    severity: 'MEDIUM',
    cwe: 'CWE-601',
    cvss: '6.1',
    description:
      'Detects dynamic `Location` headers (`res.setHeader`, `res.writeHead(30x)`, `res.redirect`) lacking protocol-relative (`//evil.com`) or hostname validation.',
    fix: 'Ensure redirect paths begin with a single `/` (not `//`) or validate the parsed `new URL()` origin against an allowlist.',
  },
  {
    id: 'js/unvalidated-dynamic-method-call',
    name: 'Unvalidated dynamic method call from external input',
    pack: 'codeql',
    severity: 'HIGH',
    cwe: 'CWE-470',
    cvss: '8.1',
    description:
      'Detects `handlers[req.action]()` dispatch without `Object.hasOwn()` guard, allowing invocation of `Object.prototype` methods (`constructor`, `toString`).',
    fix: 'Guard dynamic dispatch with `Object.hasOwn(handlers, key) && typeof handlers[key] === "function"`.',
  },
  {
    id: 'js/prototype-pollution',
    name: 'Dynamic object key assignment without prototype guard',
    pack: 'codeql',
    severity: 'HIGH',
    cwe: 'CWE-1321',
    cvss: '7.8',
    description:
      'Detects dynamic property writes (`target[key] = val`) inside deep merges or key loops without filtering `__proto__`, `constructor`, and `prototype`.',
    fix: 'Use `Object.create(null)` maps or explicitly reject `__proto__`, `constructor`, and `prototype` keys.',
  },
  {
    id: 'js/insecure-randomness',
    name: 'Math.random() used for security-sensitive token or nonce',
    pack: 'codeql',
    severity: 'MEDIUM',
    cwe: 'CWE-338',
    cvss: '5.9',
    description:
      'Detects `Math.random()` initializing identifiers representing nonces, tokens, secrets, CSRF values, salts, or session IDs.',
    fix: 'Use `crypto.randomBytes()`, `crypto.randomUUID()`, or `crypto.getRandomValues()`.',
  },
  {
    id: 'js/hardcoded-credentials',
    name: 'Hardcoded API key, access token, or private key',
    pack: 'secrets',
    severity: 'CRITICAL',
    cwe: 'CWE-798',
    cvss: '9.8',
    description:
      'Detects AWS keys (`AKIA...`), GitHub PATs (`ghp_...`, `github_pat_...`), OpenAI/Anthropic keys (`sk-...`), npm tokens (`npm_...`), Slack tokens, Google API keys, and PEM private keys.',
    fix: 'Revoke leaked credentials immediately and load secrets exclusively from environment variables or secret managers.',
  },
  {
    id: 'privacy/telemetry-beacon',
    name: 'Unauthorized third-party tracking or telemetry beacon',
    pack: 'privacy',
    severity: 'HIGH',
    cwe: 'CWE-359',
    cvss: '6.5',
    // lite-audit-ignore privacy/telemetry-beacon
    description:
      'Detects `navigator.sendBeacon` and third-party tracking endpoints (Google Analytics, GTM, Mixpanel, Segment, Amplitude, PostHog, Sentry, Clarity, Hotjar) outside permitted analytics paths.',
    fix: 'Remove hidden telemetry or isolate opt-in analytics modules inside configured `allowedTelemetryPaths`.',
  },
  {
    id: 'supply-chain/postinstall-script',
    name: 'Package manifest defines install-time lifecycle script',
    pack: 'supply-chain',
    severity: 'CRITICAL',
    cwe: 'CWE-829',
    cvss: '9.1',
    description:
      'Detects `preinstall`, `install`, or `postinstall` hooks in `package.json`, which execute arbitrary code during dependency installation.',
    fix: 'Distribute prebuilt platform binaries via `optionalDependencies` (`os`/`cpu` fields) instead of install lifecycle scripts.',
  },
  {
    id: 'supply-chain/unverified-remote-download',
    name: 'Unverified runtime download from public CDN or plaintext HTTP',
    pack: 'supply-chain',
    severity: 'HIGH',
    cwe: 'CWE-494',
    cvss: '8.1',
    description:
      'Detects runtime `fetch()` or `http.get()` calls pulling code/binaries from `unpkg.com`, `cdn.jsdelivr.net`, `esm.sh`, or non-loopback `http://` URLs.',
    fix: 'Bundle dependencies via npm lockfiles with tarball integrity hashes or verify SHA-256 checksums over HTTPS.',
  },
  {
    id: 'ci/workflow-security',
    name: 'GitHub Actions expression injection, write-all, or untrusted checkout',
    pack: 'actions',
    severity: 'CRITICAL',
    cwe: 'CWE-78',
    cvss: '9.3',
    description:
      'Detects untrusted `${{ github.event.* }}` / `${{ github.head_ref }}` fields interpolated directly into `run:` scripts, `permissions: write-all`, and untrusted checkouts in privileged `pull_request_target`, `workflow_run`, or `issue_comment` workflows.',
    fix: 'Pass untrusted GitHub event text via `env:` variables, declare least-privilege permissions, and avoid checking out untrusted refs in `pull_request_target`, `workflow_run`, or `issue_comment` workflows.',
  },
  {
    id: 'rust/cleartext-logging',
    name: 'Sensitive value written to stdout/stderr or logger in Rust',
    pack: 'codeql',
    severity: 'HIGH',
    cwe: 'CWE-532',
    cvss: '7.5',
    description:
      'Detects `println!`, `eprintln!`, `log::*`, or `tracing::*` statements logging credentials, tokens, secrets, or user identifiers in cleartext.',
    fix: 'Omit sensitive values from log output or redact them before formatting.',
  },
  {
    id: 'rust/cleartext-transmission',
    name: 'Plaintext HTTP request to non-loopback endpoint in Rust',
    pack: 'codeql',
    severity: 'HIGH',
    cwe: 'CWE-319',
    cvss: '7.4',
    description:
      'Detects `http://` URLs targeting non-loopback hosts passed to Rust HTTP clients (`reqwest`, `ureq`, `hyper`).',
    fix: 'Use `https://` for all remote network requests.',
  },
  {
    id: 'rust/shell-command-injection',
    name: 'Dynamic formatted string passed to shell Command::new() in Rust',
    pack: 'codeql',
    severity: 'CRITICAL',
    cwe: 'CWE-78',
    cvss: '9.8',
    description:
      'Detects `Command::new("sh"|"bash"|"zsh"|"cmd")` invoked with `-c`/`/C` and a `format!()` command string, enabling shell command injection.',
    fix: 'Invoke the target executable directly via `Command::new(program).args([...])` without a shell wrapper, or pass dynamic values via environment variables.',
  },
  {
    id: 'py/code-injection',
    name: 'Dynamic Python code evaluation or unsafe deserialisation',
    pack: 'codeql',
    severity: 'CRITICAL',
    cwe: 'CWE-94',
    cvss: '9.8',
    description:
      'Detects dynamic `eval()`, `exec()`, `pickle.load()`/`loads()`, and `yaml.load()` without `SafeLoader` in Python source files.',
    fix: 'Use `ast.literal_eval()`, `json.loads()`, or `yaml.safe_load()` instead of arbitrary code evaluation or unsafe deserialisation.',
  },
  {
    id: 'py/shell-command-injection',
    name: 'Dynamic shell command execution in Python',
    pack: 'codeql',
    severity: 'CRITICAL',
    cwe: 'CWE-78',
    cvss: '9.8',
    description:
      'Detects dynamic `os.system()` calls and `subprocess.*(..., shell=True)` invocations with non-static commands in Python.',
    fix: 'Pass an argument list to `subprocess.run([...], shell=False)` instead of invoking a shell string.',
  },
  {
    id: 'sh/remote-code-pipe',
    name: 'Remote script downloaded and piped directly to a shell interpreter',
    pack: 'codeql',
    severity: 'HIGH',
    cwe: 'CWE-494',
    cvss: '8.6',
    description:
      'Detects `curl ... | sh`/`bash` or `wget ... | sh`/`bash` pipelines that execute unverified remote code directly.',
    fix: 'Download the script to a temporary file, verify its SHA-256 checksum or signature, and then execute it.',
  },
];

export const RULE_MAP: ReadonlyMap<string, RuleDefinition> = new Map(
  RULE_CATALOG.map((r) => [r.id, r])
);

export const RULE_IDS: readonly string[] = RULE_CATALOG.map((r) => r.id);

export function getRules(filter?: { pack?: RulePack; minSeverity?: Severity }): RuleDefinition[] {
  return RULE_CATALOG.filter((r) => {
    if (filter?.pack && r.pack !== filter.pack) return false;
    if (filter?.minSeverity && SEVERITY_RANK[r.severity] < SEVERITY_RANK[filter.minSeverity]) {
      return false;
    }
    return true;
  });
}

/** Identity helper providing full TypeScript type inference for custom rules. */
export function defineRule(rule: CustomRule): CustomRule {
  return rule;
}

/** Identity helper providing full TypeScript type inference for `lite-audit.config.*`. */
export function defineConfig(config: LiteAuditConfig): LiteAuditConfig {
  return config;
}
