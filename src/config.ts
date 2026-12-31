/**
 * lite-audit : Config File Discovery & Options Normalization
 */

import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { RULE_MAP, SEVERITY_RANK } from './rules.js';
import type {
  AuditMode,
  AuditOptions,
  CustomRule,
  LiteAuditConfig,
  RuleOverride,
  RulePack,
  Severity,
} from './types.js';

export const DEFAULT_EXCLUDE_DIRS = [
  'node_modules',
  'dist',
  'build',
  'out',
  'coverage',
  '.git',
  '.next',
  '.nuxt',
  '.svelte-kit',
  '.turbo',
  '.docmd',
  '.cache',
  'temp',
  'tmp',
  'public',
  'vendor',
  '_backup',
  '_playground',
  'target',
  'site',
  'site-sky',
  'fixtures',
  'e2e',
];

export const DEFAULT_SAFE_HTML_HELPERS = [
  'sanitize',
  'sanitizeHtml',
  'sanitizeI18nHtml',
  'sanitizeHeadInjection',
  'escapeHtml',
  'escHtml',
  'esc',
  'attrEsc',
  'formatMarkdown',
  'getThreadSvg',
  'getStatusSvgIcon',
  'Number',
  'parseInt',
  'encodeURIComponent',
];

export const DEFAULT_SAFE_HTML_IDENTIFIERS = [
  'sanitized',
  'originalHTML',
  'origHtml',
  'prev',
  'iconSvg',
  'checkSvg',
  'copySvg',
];

export const DEFAULT_SAFE_SHELL_VALIDATORS = [
  'isValidRuntimeDepName',
  'PACKAGE_NAME_RE',
  'SAFE_PKG_RE',
  'validatePackageSpec',
];

export interface NormalizedAuditOptions {
  cwd: string;
  mode: AuditMode;
  diffRef?: string;
  pr?: number | string;
  repo?: string;
  include?: string[];
  excludeDirs: Set<string>;
  exclude: Array<string | RegExp>;
  packs: Set<RulePack>;
  disableRules: Set<string>;
  ruleOverrides: Record<string, RuleOverride>;
  minSeverity: Severity;
  failOnSeverity: Severity;
  safeHtmlHelpers: Set<string>;
  safeHtmlIdentifiers: Set<string>;
  safeShellValidators: string[];
  allowedTelemetryPaths: Array<string | RegExp>;
  allowedLifecyclePackages: Set<string>;
  allowTemplates: boolean;
  customRules: CustomRule[];
}

export function isMinifiedOrVendoredFile(relPath: string): boolean {
  const base = path.basename(relPath.replace(/\\/g, '/')).toLowerCase();
  if (
    base.endsWith('.min.js') ||
    base.endsWith('.min.mjs') ||
    base.endsWith('.min.cjs') ||
    base.endsWith('.bundle.js') ||
    base.endsWith('.bundle.mjs')
  ) {
    return true;
  }
  if (
    base.startsWith('vendor_') ||
    base.startsWith('vendor-') ||
    base.startsWith('vendor.') ||
    /(?:[-_.]vendor)\.[a-z0-9]+$/.test(base)
  ) {
    return true;
  }
  return false;
}

export function matchesPathPattern(relPath: string, patterns: Array<string | RegExp>): boolean {
  for (const pat of patterns) {
    if (typeof pat === 'string') {
      const clean = pat.replace(/\\/g, '/').replace(/\/\*\*$/, '/').replace(/^\.\//, '');
      if (relPath === clean || relPath.startsWith(clean) || relPath.includes(clean)) {
        return true;
      }
    } else if (pat instanceof RegExp && pat.test(relPath)) {
      return true;
    }
  }
  return false;
}

export function isRuleEnabledForFile(
  ruleId: string,
  relPath: string,
  opts: NormalizedAuditOptions,
  explicitPack?: RulePack
): { enabled: boolean; severity: Severity } {
  const builtin = RULE_MAP.get(ruleId);
  const pack = explicitPack || builtin?.pack || 'custom';
  const baseSeverity = builtin?.severity || 'HIGH';

  if (pack !== 'custom' && !opts.packs.has(pack)) {
    return { enabled: false, severity: baseSeverity };
  }
  if (opts.disableRules.has(ruleId)) {
    return { enabled: false, severity: baseSeverity };
  }

  const override = opts.ruleOverrides[ruleId];
  if (override) {
    if (override.enabled === false) return { enabled: false, severity: baseSeverity };
    if (override.exclude && matchesPathPattern(relPath, override.exclude)) {
      return { enabled: false, severity: baseSeverity };
    }
  }

  const effectiveSeverity = override?.severity || baseSeverity;
  if (SEVERITY_RANK[effectiveSeverity] < SEVERITY_RANK[opts.minSeverity]) {
    return { enabled: false, severity: effectiveSeverity };
  }

  return { enabled: true, severity: effectiveSeverity };
}

export async function loadAuditConfig(
  cwd: string,
  explicitPath?: string | false
): Promise<LiteAuditConfig> {
  if (explicitPath === false) return {};

  const candidates = explicitPath
    ? [path.resolve(cwd, explicitPath)]
    : [
        path.join(cwd, 'lite-audit.config.json'),
        path.join(cwd, 'lite-audit.config.mjs'),
        path.join(cwd, 'lite-audit.config.js'),
      ];

  for (const candidate of candidates) {
    if (!fs.existsSync(candidate)) continue;
    if (candidate.endsWith('.json')) {
      return JSON.parse(fs.readFileSync(candidate, 'utf8')) as LiteAuditConfig;
    }
    const mod = await import(pathToFileURL(candidate).href);
    return (mod.default || mod) as LiteAuditConfig;
  }

  const pkgJsonPath = path.join(cwd, 'package.json');
  if (fs.existsSync(pkgJsonPath)) {
    try {
      const pkg = JSON.parse(fs.readFileSync(pkgJsonPath, 'utf8'));
      if (pkg && typeof pkg.liteAudit === 'object' && pkg.liteAudit !== null) {
        return pkg.liteAudit as LiteAuditConfig;
      }
    } catch {
      // Ignore malformed package.json during config probe
    }
  }

  return {};
}

export function normalizeOptions(
  opts: AuditOptions = {},
  fileConfig: LiteAuditConfig = {}
): NormalizedAuditOptions {
  const cwd = path.resolve(opts.cwd || process.cwd());
  const allPacks: RulePack[] = ['codeql', 'secrets', 'privacy', 'supply-chain', 'actions', 'custom'];
  const selectedPacks = opts.packs || fileConfig.packs || allPacks;

  return {
    cwd,
    mode: opts.mode || 'full',
    diffRef: opts.diffRef,
    pr: opts.pr,
    repo: opts.repo,
    include: opts.include || fileConfig.include,
    excludeDirs: new Set([
      ...DEFAULT_EXCLUDE_DIRS,
      ...(fileConfig.excludeDirs || []),
      ...(opts.excludeDirs || []),
    ]),
    exclude: [...(fileConfig.exclude || []), ...(opts.exclude || [])],
    packs: new Set([...selectedPacks, 'custom']),
    disableRules: new Set([
      ...(fileConfig.disableRules || []),
      ...(opts.disableRules || []),
    ]),
    ruleOverrides: {
      ...(fileConfig.ruleOverrides || {}),
      ...(opts.ruleOverrides || {}),
    },
    minSeverity: opts.minSeverity || fileConfig.minSeverity || 'LOW',
    failOnSeverity: opts.failOnSeverity || fileConfig.failOnSeverity || 'LOW',
    safeHtmlHelpers: new Set([
      ...DEFAULT_SAFE_HTML_HELPERS,
      ...(fileConfig.safeHtmlHelpers || []),
      ...(opts.safeHtmlHelpers || []),
    ]),
    safeHtmlIdentifiers: new Set([
      ...DEFAULT_SAFE_HTML_IDENTIFIERS,
      ...(fileConfig.safeHtmlIdentifiers || []),
      ...(opts.safeHtmlIdentifiers || []),
    ]),
    safeShellValidators: [
      ...DEFAULT_SAFE_SHELL_VALIDATORS,
      ...(fileConfig.safeShellValidators || []),
      ...(opts.safeShellValidators || []),
    ],
    allowedTelemetryPaths: [
      ...(fileConfig.allowedTelemetryPaths || []),
      ...(opts.allowedTelemetryPaths || []),
    ],
    allowedLifecyclePackages: new Set([
      ...(fileConfig.allowedLifecyclePackages || []),
      ...(opts.allowedLifecyclePackages || []),
    ]),
    allowTemplates:
      opts.allowTemplates !== undefined
        ? opts.allowTemplates
        : fileConfig.allowTemplates !== undefined
          ? fileConfig.allowTemplates
          : true,
    customRules: [...(fileConfig.customRules || []), ...(opts.customRules || [])],
  };
}
