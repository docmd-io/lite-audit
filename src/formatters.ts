/**
 * lite-audit : Terminal, JSON & SARIF 2.1.0 Formatters
 */

import { RULE_CATALOG, RULE_MAP } from './rules.js';
import type { AuditReport, Severity } from './types.js';

export interface TerminalFormatOptions {
  skipHeader?: boolean;
  quiet?: boolean;
  color?: boolean;
}

function sarifLevel(severity: Severity): 'error' | 'warning' | 'note' {
  if (severity === 'CRITICAL' || severity === 'HIGH') return 'error';
  if (severity === 'MEDIUM') return 'warning';
  return 'note';
}

export function formatTerminal(report: AuditReport, opts: TerminalFormatOptions = {}): string {
  if (opts.quiet && report.findings.length === 0) return '';

  const useColor =
    opts.color !== undefined
      ? opts.color
      : !process.env.NO_COLOR && process.env.FORCE_COLOR !== '0';

  const c = (code: string) => (useColor ? code : '');
  const accent = c('\x1b[38;5;39m');
  const reset = c('\x1b[0m');
  const dim = c('\x1b[2m');
  const bold = c('\x1b[1m');
  const green = c('\x1b[32m');
  const red = c('\x1b[31m');
  const yellow = c('\x1b[33m');
  const magenta = c('\x1b[35m');

  const out: string[] = [];

  if (!opts.skipHeader) {
    const title =
      report.mode === 'pr'
        ? 'lite-audit : PR Security & Privacy Audit'
        : report.mode === 'full'
          ? 'lite-audit : Security & Privacy Audit'
          : 'lite-audit : Diff Security & Privacy Audit';
    out.push(`${accent}┌─ ${title}${reset}`);
    out.push(`${accent}│${reset}  Scope: ${report.scope}`);
  }

  if (report.findings.length > 0) {
    if (!opts.skipHeader) out.push(`${accent}│${reset}`);
    const prefix = opts.skipHeader ? `${accent}│${reset}     ` : `${accent}│${reset}  `;

    for (const f of report.findings) {
      const sevColor = f.severity === 'CRITICAL' || f.severity === 'HIGH' ? red : yellow;
      const badgeTxt = f.badge ? ` ${magenta}${bold}[${f.badge}]${reset}` : '';
      const loc = f.column ? `${f.file}:${f.line}:${f.column}` : `${f.file}:${f.line}`;
      out.push(
        `${prefix}[${sevColor}${bold}${f.severity}${reset}] ${yellow}${f.ruleId}${reset} : ${f.name}${badgeTxt}`
      );
      out.push(`${prefix}Location: ${accent}${loc}${reset}`);
      if (f.code) {
        out.push(`${prefix}${dim}Code: ${f.code}${f.code.length >= 110 ? '...' : ''}${reset}`);
      }
      if (f.fix) {
        out.push(`${prefix}${dim}Fix:  ${f.fix}${reset}`);
      }
      out.push(`${accent}│${reset}`);
    }

    const summaryLine = `${red}Found ${report.findings.length} finding(s) across ${report.filesScanned} file(s) in ${report.elapsedMs}ms.${reset}`;
    if (!opts.skipHeader) {
      out.push(`${accent}│${reset}  ${summaryLine}`);
      out.push(`${accent}└──────────────────────────────────────────────────────────${reset}`);
    } else {
      out.push(`${prefix}${summaryLine}`);
    }
  } else if (!opts.skipHeader) {
    out.push(`${accent}│${reset}`);
    out.push(
      `${accent}│${reset}  ${green}0 security, privacy, supply-chain, or workflow issues (${report.rulesChecked} rules · ${report.filesScanned} files · ${report.elapsedMs}ms).${reset}`
    );
    out.push(`${accent}└──────────────────────────────────────────────────────────${reset}`);
  }

  return out.join('\n');
}

export function formatJson(report: AuditReport): string {
  return JSON.stringify(report, null, 2);
}

/**
 * Emit OASIS SARIF 2.1.0 compatible with GitHub Code Scanning (`upload-sarif`)
 * and IDE SARIF viewers.
 */
export function formatSarif(report: AuditReport, version = '0.1.0'): string {
  const activeRuleIds = new Set<string>(RULE_CATALOG.map((r) => r.id));
  for (const f of report.findings) activeRuleIds.add(f.ruleId);

  const sarifRules = Array.from(activeRuleIds).map((id) => {
    const meta = RULE_MAP.get(id);
    if (meta) {
      const tags = ['security', meta.pack];
      if (meta.cwe) tags.push(`external/cwe/${meta.cwe.toLowerCase()}`);
      return {
        id: meta.id,
        name: meta.name,
        shortDescription: { text: meta.name },
        fullDescription: { text: meta.description },
        help: { text: meta.fix, markdown: `**Remediation:** ${meta.fix}` },
        defaultConfiguration: { level: sarifLevel(meta.severity) },
        properties: {
          tags,
          'security-severity': meta.cvss || '7.0',
        },
      };
    }
    const sample = report.findings.find((f) => f.ruleId === id);
    return {
      id,
      name: sample?.name || id,
      shortDescription: { text: sample?.name || id },
      help: { text: sample?.fix || '' },
      defaultConfiguration: { level: sarifLevel(sample?.severity || 'MEDIUM') },
      properties: { tags: ['security', 'custom'] },
    };
  });

  const results = report.findings.map((f) => ({
    ruleId: f.ruleId,
    level: sarifLevel(f.severity),
    message: { text: `${f.name}. ${f.fix}`.trim() },
    locations: [
      {
        physicalLocation: {
          artifactLocation: {
            uri: f.file,
            uriBaseId: '%SRCROOT%',
          },
          region: {
            startLine: Math.max(1, f.line),
            ...(f.column ? { startColumn: Math.max(1, f.column) } : {}),
            ...(f.code ? { snippet: { text: f.code } } : {}),
          },
        },
      },
    ],
  }));

  const sarif = {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'lite-audit',
            version,
            informationUri: 'https://github.com/docmd-io/lite-audit',
            rules: sarifRules,
          },
        },
        results,
      },
    ],
  };

  return JSON.stringify(sarif, null, 2);
}
