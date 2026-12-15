# lite-audit

**CodeQL-Aligned AST Security, Secret, Privacy, and Supply-Chain Scanner for JavaScript and TypeScript.**

`lite-audit` is an ultra-lightweight, zero-binary static application security testing (**SAST**) engine and CLI for Node.js, TypeScript, and modern JavaScript toolchains. While `npm audit` only checks `node_modules` dependency advisories, `lite-audit` parses your actual source code, EJS templates, package manifests, git diffs, pull requests, and GitHub Actions workflows into an AST to catch real vulnerabilities locally in milliseconds, before pushing to GitHub CodeQL.

## Why lite-audit?

- **CodeQL-Grade AST Precision, Zero Heavy Runtime**: Catches the exact CWE classes flagged by GitHub CodeQL (`security-extended`), including incomplete multi-character sanitization, HTML5 `--!>` bad tag filters, double entity unescaping, quote-backslash escapes, polynomial ReDoS, DOM/reflected/exception XSS, shell command injection, second-order `git` argument injection, prototype pollution, and open redirects, without a 500 MB Java/CodeQL CLI install.
- **In-Memory PR & Commit Diff Auditing**: Audit staged changes (`--staged`), local commits (`--changed`), arbitrary refs (`--diff origin/main`), or live GitHub Pull Requests (`--pr 329`) directly from your terminal. Unified diff hunks are patched in memory so untrusted fork PRs never have to be checked out onto your disk.
- **5-in-1 Security & Privacy Coverage**:
  1. **CodeQL-Aligned JS/TS/EJS AST Rules** (18 CWE-mapped rules)
  2. **Secret Scanning** (AWS, GitHub PATs, OpenAI, Anthropic, npm, Slack, Google API keys, PEM private keys)
  3. **Zero-Telemetry Privacy Gate** (blocks unauthorized tracking beacons outside allowlisted analytics modules)
  4. **Supply-Chain Hardening** (blocks unauthorized `preinstall`/`install`/`postinstall` hooks and unverified runtime CDN/HTTP code fetches)
  5. **GitHub Actions Workflow Security** (catches `${{ github.event.* }}` script injection, `permissions: write-all`, and unsafe `pull_request_target` checkouts)
- **Built for Pipelines & Custom Tools**: First-class TypeScript programmatic API (`auditProject`, `auditSourceText`, `auditDiff`, `auditGitHubPR`, `defineRule`, `defineConfig`) plus terminal, JSON, and **OASIS SARIF 2.1.0** output for GitHub Code Scanning.

## Comparison

| Capability | `npm audit` | GitHub CodeQL CLI | `eslint-plugin-security` | `lite-audit` |
| :--- | :--- | :--- | :--- | :--- |
| **Scans Your First-Party Code** | No (deps only) | Yes | Partial | **Yes (TS/JS/JSX/EJS AST)** |
| **Install Footprint** | Built-in | ~500 MB binary | ~15 MB | **~1.4 MB pure JS** |
| **400-File Monorepo Scan Time** | N/A | 2 to 5 minutes | 4 to 10 seconds | **< 400ms** |
| **In-Memory Remote PR Audit (`--pr`)** | No | No | No | **Yes** |
| **Secrets, Privacy & Actions YAML** | No | Separate tools | No | **Built-in** |
| **SARIF 2.1.0 & Programmatic API** | JSON only | SARIF CLI | ESLint API | **Terminal + JSON + SARIF + TS API** |

## Installation

```bash
# Run instantly without installing
npx lite-audit

# Or add to your project / monorepo devDependencies
npm install -D lite-audit
pnpm add -D lite-audit
```

## CLI Quick Start

```bash
# Full repository audit (automatically badges uncommitted/unpushed lines)
npx lite-audit

# Pre-commit hook: scan only staged git changes
npx lite-audit --staged

# Local branch check: scan uncommitted work + unpushed commits
npx lite-audit --changed

# Compare against a base branch in CI
npx lite-audit --diff origin/main

# Audit a GitHub Pull Request in-memory without checking out the branch
npx lite-audit --pr 42
npx lite-audit --pr 42 --repo owner/repo

# Emit SARIF 2.1.0 for GitHub Code Scanning or JSON for custom pipelines
npx lite-audit --sarif > results.sarif
npx lite-audit --json

# List all 23 built-in rules with CWE IDs and severity levels
npx lite-audit --list-rules
```

### CLI Options

| Flag | Description |
| :--- | :--- |
| `[dir]` | Target directory to scan (defaults to current working directory). |
| `--changed` | Scan uncommitted working tree changes and unpushed local commits. |
| `--staged` | Scan staged git index changes (`git diff --cached`). |
| `--diff [ref]` | Scan changes relative to `<ref>` (for example `origin/main` or `HEAD~1`). |
| `--pr <number>` | Fetch PR diff via `gh pr diff` and audit touched files in memory. |
| `--repo <owner/repo>` | Target a remote GitHub repository when combined with `--pr`. |
| `--config <path>` | Explicit path to `lite-audit.config.{json,mjs,js}`. |
| `--no-config` | Ignore configuration files. |
| `--include <paths>` | Comma-separated subdirectories or files to scan (for example `src,scripts`). |
| `--pack <packs>` | Comma-separated rule packs: `codeql,secrets,privacy,supply-chain,actions`. |
| `--ignore-rule <ids>` | Comma-separated rule IDs to disable. |
| `--severity <level>` | Minimum reported severity: `low`, `medium`, `high`, `critical`. |
| `--fail-on <level>` | Minimum severity that triggers exit code `1` (default: `low`). |
| `--json` | Emit structured JSON report. |
| `--sarif` | Emit OASIS SARIF 2.1.0 report. |
| `--skip-header` | Compact output mode for embedding inside parent TUI pipelines. |
| `--quiet`, `-q` | Produce zero stdout when no findings are detected. |
| `--no-color` | Disable ANSI terminal colors. |

## Programmatic API (Embed in Your Own Tools & Pipelines)

`lite-audit` is designed from the ground up to be embedded directly inside verification scripts, build tools, monorepo runners, pre-publish gates, and PR bots.

### 1. Audit a Project or Monorepo

```ts
import { auditProject, formatTerminal } from 'lite-audit';

const report = await auditProject({
  cwd: process.cwd(),
  include: ['packages', 'tools', 'tests'],
  allowedTelemetryPaths: ['packages/plugins/analytics/'],
  failOnSeverity: 'MEDIUM',
});

console.log(formatTerminal(report, { skipHeader: false }));

if (!report.ok) {
  process.exit(report.exitCode);
}
```

### 2. Audit Raw Source Strings, Manifests, or Workflows In-Memory

```ts
import {
  auditSourceText,
  auditPackageJsonText,
  auditWorkflowText,
} from 'lite-audit';

const findings = auditSourceText(
  `const html = raw.replace(/&amp;/g, '&').replace(/&lt;/g, '<');`,
  'src/decode.ts'
);
// -> [{ ruleId: 'js/double-escaping', severity: 'HIGH', cwe: 'CWE-116', line: 1, ... }]

const pkgFindings = auditPackageJsonText(pkgJsonString, 'packages/foo/package.json');
const ciFindings = auditWorkflowText(workflowYamlString, '.github/workflows/ci.yml');
```

### 3. Audit Unified Git Diffs or GitHub PRs Programmatically

```ts
import { auditDiff, auditGitHubPR, formatSarif } from 'lite-audit';

// Audit any unified diff string (from git hooks, Octokit, or custom CI)
const diffReport = await auditDiff(unifiedDiffString, {
  cwd: '/path/to/repo',
  badge: 'PR #128',
});

// Or audit a live GitHub Pull Request directly
const prReport = await auditGitHubPR(128, {
  repo: 'docmd-io/docmd',
});

const sarifJson = formatSarif(prReport);
```

### 4. Custom AST & Pattern Rules (`defineRule` & `defineConfig`)

Create a `lite-audit.config.mjs` (or `lite-audit.config.json`, or `"liteAudit"` in `package.json`) to configure policies and register custom regex or Babel/ESTree AST rules:

```js
// lite-audit.config.mjs
import { defineConfig, defineRule } from 'lite-audit';

const noRawEjsRule = defineRule({
  id: 'custom/raw-ejs-output',
  name: 'Unescaped raw EJS output (<%-)',
  severity: 'MEDIUM',
  cwe: 'CWE-79',
  include: ['.ejs'],
  pattern: /<%-/g,
  filter: ({ line }) => !line.includes('escapeHtml(') && !line.includes('JSON.stringify('),
  fix: 'Use `<%=` escaped output or wrap trusted markup explicitly.',
});

const noDebuggerAstRule = defineRule({
  id: 'custom/no-debugger',
  name: 'Debugger statement in production source',
  severity: 'MEDIUM',
  fix: 'Remove debugger statements before release.',
  check: ({ ast }) => {
    const hits = [];
    for (const node of ast?.program?.body || []) {
      if (node.type === 'DebuggerStatement') {
        hits.push({ line: node.loc.start.line });
      }
    }
    return hits;
  },
});

export default defineConfig({
  include: ['src', 'packages'],
  allowedTelemetryPaths: ['packages/analytics/'],
  safeHtmlHelpers: ['sanitizeCustomHtml'],
  customRules: [noRawEjsRule, noDebuggerAstRule],
});
```

## CI/CD & GitHub Code Scanning Integration

Run `lite-audit` in GitHub Actions to fail fast in under 2 seconds and optionally upload SARIF results directly to the GitHub Security tab:

```yaml
name: Security Audit
on: [push, pull_request]

permissions:
  contents: read
  security-events: write

jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: '22'
      - name: Run lite-audit
        run: npx lite-audit --sarif > lite-audit.sarif
      - name: Upload SARIF to GitHub Security
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: lite-audit.sarif
```

## Built-in Rule Reference (24 Rules)

| Rule ID | Pack | Severity | CWE | Summary |
| :--- | :--- | :--- | :--- | :--- |
| `js/bad-tag-filter` | `codeql` | HIGH | CWE-116 | HTML comment `-->` missing `--!?>` or `<script>` filter missing `/i` or closing tag attributes |
| `js/incomplete-multi-character-sanitization` | `codeql` | HIGH | CWE-116 | Single-pass `.replace()` tag/comment/`../` stripping or chained regex HTML `<script>`/`on*=` stripping |
| `js/incomplete-sanitization` | `codeql` | HIGH | CWE-116 | First-match-only `.replace('<', ...)` or quote backslash escaping without `\\` escape |
| `js/double-escaping` | `codeql` | HIGH | CWE-116 | Unescaping `&amp;` before `&lt;`/`&gt;` or escaping `&` after `<`/`>` |
| `js/incomplete-html-attribute-sanitization` | `codeql` | MEDIUM | CWE-79 | Escaping `<`/`>` inside quoted HTML attributes without escaping quotes |
| `js/incomplete-url-substring-sanitization` | `codeql` | HIGH | CWE-20 | Bypassable `.includes('domain.com')` or `.includes('https://domain.com/path')` URL checks |
| `js/path-injection` | `codeql` | HIGH | CWE-22 | HTTP-derived path passed to Node.js `fs` sinks without explicit `startsWith(root + path.sep)` barrier |
| `js/shell-command-injection` | `codeql` | CRITICAL | CWE-78 | Dynamic strings in `exec`/`execSync` or unvalidated `shell: true` spawns |
| `js/second-order-command-line-injection` | `codeql` | HIGH | CWE-88 | Dynamic `git` arguments without `"--"` separator or leading-hyphen rejection |
| `js/polynomial-redos` | `codeql` | HIGH | CWE-1333 | Nested overlapping quantifiers `(a+)+` or unanchored trailing repetitions `/-+$/`, `/\/+$/` |
| `js/code-injection` | `codeql` | CRITICAL | CWE-94 | `eval()`, `new Function()`, or string arguments to `setTimeout`/`setInterval` |
| `js/xss-dom-sink` | `codeql` | HIGH | CWE-79 | Unescaped dynamic values assigned to `innerHTML`, `outerHTML`, or `document.write()` |
| `js/xss-through-dom` | `codeql` | HIGH | CWE-79 | DOM `.textContent`/`.value`/`getAttribute`/`dataset` reinterpreted as raw HTML |
| `js/xss-through-exception` | `codeql` | HIGH | CWE-79 | Unescaped `err.message` or `err.stack` rendered into DOM or HTTP HTML |
| `js/reflected-xss` | `codeql` | HIGH | CWE-79 | Unescaped `req.url` or query input written into HTTP HTML responses |
| `js/server-side-unvalidated-url-redirection` | `codeql` | MEDIUM | CWE-601 | Unvalidated dynamic `Location` redirect headers |
| `js/unvalidated-dynamic-method-call` | `codeql` | HIGH | CWE-470 | `handlers[req.action]()` without `Object.hasOwn()` guard |
| `js/prototype-pollution` | `codeql` | HIGH | CWE-1321 | Dynamic `target[key] = val` merge writes without `__proto__`/`constructor` guard |
| `js/insecure-randomness` | `codeql` | MEDIUM | CWE-338 | `Math.random()` used for tokens, nonces, salts, secrets, or session IDs |
| `js/hardcoded-credentials` | `secrets` | CRITICAL | CWE-798 | Hardcoded AWS, GitHub, OpenAI, Anthropic, npm, Slack, Google keys, or PEM private keys |
| `privacy/telemetry-beacon` | `privacy` | HIGH | CWE-359 | `navigator.sendBeacon` or third-party analytics SDKs outside `allowedTelemetryPaths` |
| `supply-chain/postinstall-script` | `supply-chain` | CRITICAL | CWE-829 | `preinstall`, `install`, or `postinstall` hooks in `package.json` |
| `supply-chain/unverified-remote-download` | `supply-chain` | HIGH | CWE-494 | Runtime `fetch`/`http.get` from `unpkg.com`, `cdn.jsdelivr.net`, `esm.sh`, or plain `http://` |
| `ci/workflow-security` | `actions` | CRITICAL | CWE-78 | Untrusted `${{ github.event.* }}` in `run:`, `write-all` permissions, or unsafe PR checkouts |

## Inline Suppressions

Suppress intentional false positives on the current or next line globally or for specific rule IDs:

```ts
// lite-audit-ignore js/xss-dom-sink : static SVG icon markup
iconEl.innerHTML = trustedSvgMarkup;
```

## License

MIT - Developed under the [docmd](https://docmd.io) ecosystem.
