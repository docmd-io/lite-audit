<div align="center">

  <h1>lite-audit</h1>

  <p>
    <b>Zero-dependency AST and polyglot security, secret, privacy, and supply-chain scanner.</b><br/>
    Audits JS/TS, inline HTML scripts, Rust, Python, Shell, git diffs, pull requests, and CI workflows locally in milliseconds.
  </p>

  <p>
    <a href="https://www.npmjs.com/package/lite-audit"><img src="https://img.shields.io/npm/v/lite-audit.svg?style=flat-square&color=CB3837" alt="npm version"></a>
    <a href="https://www.npmjs.com/package/lite-audit?activeTab=versions"><img src="https://img.shields.io/npm/dm/lite-audit.svg?style=flat-square&color=38bd24" alt="monthly downloads"></a>
    <a href="https://github.com/docmd-io/lite-audit"><img src="https://img.shields.io/github/stars/docmd-io/lite-audit?style=flat-square&logo=github" alt="GitHub stars"></a>
    <a href="https://github.com/docmd-io/lite-audit/blob/main/LICENSE"><img src="https://img.shields.io/github/license/docmd-io/lite-audit.svg?style=flat-square&color=A31F34" alt="MIT licence"></a>
  </p>

  <p><b>
    <a href="https://docs.docmd.io/lite-audit/">Documentation</a> &nbsp;•&nbsp;
    <a href="https://www.npmjs.com/package/lite-audit">npm</a> &nbsp;•&nbsp;
    <a href="https://github.com/docmd-io/lite-audit/issues">Issues</a>
  </b></p>

</div>

## Install

```bash
npm install -D lite-audit
```

Or run directly without installing:

```bash
npx lite-audit
```

## Quick Start

```bash
# Audit the full repository
npx lite-audit

# Scan only staged git changes (pre-commit) or uncommitted work
npx lite-audit --staged
npx lite-audit --changed

# Audit a GitHub pull request in memory without checking it out
npx lite-audit --pr 42

# Emit SARIF 2.1.0 for GitHub Code Scanning
npx lite-audit --sarif > results.sarif
```

## Capabilities

* **AST vulnerability detection:** Parses JS, TS, JSX, EJS, and inline HTML/Svelte/Vue `<script>` blocks into ASTs to catch CWE-mapped XSS, injection, sanitisation, URL scheme, prototype pollution, ReDoS, and open-redirect issues locally.
* **Zero-dependency polyglot checks:** Scans Rust, Python, Go, Swift, Shell, Ruby, PHP, and Java for leaked credentials plus high-signal CodeQL-aligned cleartext logging, HTTP transmission, shell injection, and remote-pipe flaws without heavy language toolchains.
* **Secrets, privacy, and supply chain:** Detects leaked API tokens, unauthorised telemetry beacons, risky lifecycle install scripts, and unsafe GitHub Actions workflow expressions, while automatically skipping minified and vendored bundles.
* **Diff and remote PR auditing:** Audits staged changes, branch diffs, and GitHub pull requests directly in memory.
* **Programmatic TypeScript API:** Embed `auditProject`, `auditSourceText`, `auditPolyglotText`, `auditDiff`, `auditGitHubPR`, and custom rules via `defineRule` in your own CLIs and CI pipelines.

**[Read the full lite-audit documentation →](https://docs.docmd.io/lite-audit/)**

## Ecosystem

`lite-audit` is an independent library usable in any JavaScript or TypeScript project, maintained as part of the [docmd](https://github.com/docmd-io/docmd) ecosystem.

## Licence

MIT Licence. See [LICENSE](https://github.com/docmd-io/lite-audit/blob/main/LICENSE) for details.