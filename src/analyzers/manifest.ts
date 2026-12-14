/**
 * lite-audit : Package Manifest Supply-Chain Analyzer
 */

import { isRuleEnabledForFile, normalizeOptions, type NormalizedAuditOptions } from '../config.js';
import { RULE_MAP } from '../rules.js';
import type { AuditFinding, AuditOptions } from '../types.js';

export function auditPackageJsonText(
  content: string,
  relPath = 'package.json',
  options?: AuditOptions | NormalizedAuditOptions
): AuditFinding[] {
  const opts =
    options && 'excludeDirs' in options && options.excludeDirs instanceof Set
      ? (options as NormalizedAuditOptions)
      : normalizeOptions(options as AuditOptions);

  const ruleCheck = isRuleEnabledForFile('supply-chain/postinstall-script', relPath, opts);
  if (!ruleCheck.enabled) return [];

  const findings: AuditFinding[] = [];
  try {
    const pkg = JSON.parse(content);
    const pkgName = typeof pkg.name === 'string' ? pkg.name : '';
    if (
      opts.allowedLifecyclePackages.has(relPath) ||
      (pkgName && opts.allowedLifecyclePackages.has(pkgName))
    ) {
      return [];
    }

    const scripts = pkg.scripts || {};
    const lines = content.split('\n');
    const ruleMeta = RULE_MAP.get('supply-chain/postinstall-script')!;

    for (const hook of ['preinstall', 'install', 'postinstall']) {
      if (typeof scripts[hook] === 'string' && scripts[hook].trim()) {
        const lineIdx = lines.findIndex((l) => new RegExp(`"${hook}"\\s*:`).test(l));
        findings.push({
          ruleId: 'supply-chain/postinstall-script',
          pack: 'supply-chain',
          cwe: ruleMeta.cwe,
          name: `Package defines "${hook}" install lifecycle script`,
          severity: ruleCheck.severity,
          file: relPath,
          line: lineIdx !== -1 ? lineIdx + 1 : 1,
          code: `"${hook}": "${scripts[hook]}"`.slice(0, 110),
          fix: ruleMeta.fix,
        });
      }
    }
  } catch {
    // Malformed JSON is handled by build/lint pipelines
  }

  return findings;
}
