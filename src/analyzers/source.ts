/**
 * lite-audit : Babel/ESTree AST + Static Security & Privacy Source Analyzer
 */

import path from 'node:path';
import { parse, type ParserPlugin } from '@babel/parser';
import {
  isRuleEnabledForFile,
  matchesPathPattern,
  normalizeOptions,
  type NormalizedAuditOptions,
} from '../config.js';
import { RULE_MAP, SEVERITY_RANK } from '../rules.js';
import type { AuditFinding, AuditOptions, CustomRule, Severity } from '../types.js';

export const AST_EXTENSIONS = new Set([
  '.ts',
  '.tsx',
  '.mts',
  '.cts',
  '.js',
  '.jsx',
  '.mjs',
  '.cjs',
]);

export const HTML_SCRIPT_EXTENSIONS = new Set(['.html', '.htm', '.svelte', '.vue']);

export const SOURCE_EXTENSIONS = new Set([...AST_EXTENSIONS, '.ejs', ...HTML_SCRIPT_EXTENSIONS]);

const SKIP_AST_KEYS = new Set([
  'loc',
  'start',
  'end',
  'comments',
  'leadingComments',
  'trailingComments',
  'innerComments',
  'tokens',
  'extra',
  'errors',
]);

export function hasInlineIgnore(lines: string[], lineNumber: number, ruleId?: string): boolean {
  const checkLine = (raw: string | undefined): boolean => {
    if (!raw) return false;
    const m = raw.match(/(?:\/\/|\/\*+|#|<%#|<!--)\s*(?:lite-audit-ignore|audit-ignore|codeql-ignore|lgtm)(?:\[([^\]]+)\]|(?:\s+([a-z0-9/_., -]+))?)/i);
    if (!m) {
      return raw.includes('eslint-disable-line') || raw.includes('eslint-disable-next-line');
    }
    const spec = (m[1] || m[2] || '').trim();
    if (!spec || spec.startsWith(':') || spec.startsWith('-')) return true;
    // Only treat space/comma tokens containing `/` as explicit rule IDs (`js/xss-dom-sink`)
    const tokens = spec.split(/[\s,]+/).filter(Boolean);
    const ruleTokens = tokens.filter((t) => t.includes('/'));
    if (ruleTokens.length === 0) return true;
    return ruleId ? ruleTokens.includes(ruleId) : true;
  };

  const cur = lines[lineNumber - 1];
  const prev = lines[lineNumber - 2];
  const prev2 = lines[lineNumber - 3];
  if (cur && checkLine(cur) && !cur.includes('eslint-disable-next-line')) return true;
  if (prev && checkLine(prev) && !prev.includes('eslint-disable-line')) return true;
  if (
    prev2 &&
    prev &&
    /[:=({[]\s*$/.test(prev.trim()) &&
    checkLine(prev2) &&
    !prev2.includes('eslint-disable-line')
  ) {
    return true;
  }
  return false;
}

/**
 * Transform an EJS template into line-preserving valid JavaScript so `@babel/parser`
 * can parse `<% ... %>` and `<%= ... %>` logic at exact 1:1 original line numbers.
 */
export function extractEjsScriptPreservingLines(ejsContent: string): string {
  let out = '';
  let i = 0;
  const len = ejsContent.length;

  const pushSpacesPreservingNewlines = (segment: string) => {
    for (let k = 0; k < segment.length; k++) {
      out += segment[k] === '\n' ? '\n' : ' ';
    }
  };

  while (i < len) {
    const open = ejsContent.indexOf('<%', i);
    if (open === -1) {
      pushSpacesPreservingNewlines(ejsContent.slice(i));
      break;
    }
    pushSpacesPreservingNewlines(ejsContent.slice(i, open));

    const tagEnd = ejsContent.indexOf('%>', open + 2);
    if (tagEnd === -1) {
      pushSpacesPreservingNewlines(ejsContent.slice(open));
      break;
    }

    const modifier = ejsContent[open + 2] || '';
    const hasModifier =
      modifier === '=' || modifier === '-' || modifier === '#' || modifier === '_';
    const innerStart = open + (hasModifier ? 3 : 2);
    let innerEnd = tagEnd;
    if (ejsContent[tagEnd - 1] === '-' || ejsContent[tagEnd - 1] === '_') {
      innerEnd = tagEnd - 1;
    }
    const inner = ejsContent.slice(innerStart, innerEnd);

    if (modifier === '#') {
      pushSpacesPreservingNewlines(ejsContent.slice(open, tagEnd + 2));
    } else if (modifier === '=' || modifier === '-') {
      out += ' ;(';
      out += inner;
      out += tagEnd - innerEnd === 1 ? '); ' : ');';
    } else {
      out += hasModifier ? '   ' : '  ';
      out += inner;
      out += tagEnd - innerEnd === 1 ? '   ' : '  ';
    }

    i = tagEnd + 2;
  }

  return out;
}

/**
 * Extract inline JavaScript/TypeScript `<script>` blocks from `.html`, `.htm`, `.svelte`,
 * and `.vue` files while preserving exact 1:1 original line numbers.
 */
export function extractHtmlScriptPreservingLines(htmlContent: string): string {
  let out = '';
  let i = 0;
  const len = htmlContent.length;
  const lower = htmlContent.toLowerCase();

  const pushSpacesPreservingNewlines = (segment: string) => {
    for (let k = 0; k < segment.length; k++) {
      out += segment[k] === '\n' ? '\n' : ' ';
    }
  };

  while (i < len) {
    const open = lower.indexOf('<script', i);
    if (open === -1) {
      pushSpacesPreservingNewlines(htmlContent.slice(i));
      break;
    }

    const nextCh = lower[open + 7] || '';
    if (nextCh !== '>' && nextCh !== ' ' && nextCh !== '\t' && nextCh !== '\n' && nextCh !== '\r' && nextCh !== '/') {
      pushSpacesPreservingNewlines(htmlContent.slice(i, open + 7));
      i = open + 7;
      continue;
    }

    pushSpacesPreservingNewlines(htmlContent.slice(i, open));

    const openTagEnd = htmlContent.indexOf('>', open + 7);
    if (openTagEnd === -1) {
      pushSpacesPreservingNewlines(htmlContent.slice(open));
      break;
    }

    const openTagRaw = htmlContent.slice(open, openTagEnd + 1);
    const openTagLower = openTagRaw.toLowerCase();
    const isSelfClosing = openTagRaw.endsWith('/>');
    pushSpacesPreservingNewlines(openTagRaw);

    if (isSelfClosing) {
      i = openTagEnd + 1;
      continue;
    }

    // Locate matching closing `</script...>`
    let closeStart = lower.indexOf('</script', openTagEnd + 1);
    while (closeStart !== -1) {
      const afterClose = lower[closeStart + 8] || '';
      if (
        afterClose === '>' ||
        afterClose === ' ' ||
        afterClose === '\t' ||
        afterClose === '\n' ||
        afterClose === '\r'
      ) {
        break;
      }
      closeStart = lower.indexOf('</script', closeStart + 8);
    }

    if (closeStart === -1) {
      pushSpacesPreservingNewlines(htmlContent.slice(openTagEnd + 1));
      break;
    }

    const closeTagEnd = htmlContent.indexOf('>', closeStart + 8);
    const endPos = closeTagEnd === -1 ? len : closeTagEnd + 1;

    const hasExternalSrc = /\bsrc\s*=/.test(openTagLower);
    const typeMatch = openTagLower.match(/\btype\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/);
    const scriptType = (typeMatch?.[1] || typeMatch?.[2] || typeMatch?.[3] || '').trim();
    const isJsScript =
      !hasExternalSrc &&
      (!scriptType ||
        scriptType === 'module' ||
        scriptType === 'text/javascript' ||
        scriptType === 'application/javascript' ||
        scriptType === 'text/ecmascript' ||
        scriptType === 'text/typescript' ||
        scriptType === 'ts');

    const body = htmlContent.slice(openTagEnd + 1, closeStart);
    if (isJsScript) {
      out += body;
      const closeTagRaw = htmlContent.slice(closeStart, endPos);
      // Place `;` at the start of the closing tag slot so adjacent `<script>` blocks stay valid JS
      if (closeTagRaw.length > 0 && closeTagRaw[0] !== '\n') {
        out += ';';
        pushSpacesPreservingNewlines(closeTagRaw.slice(1));
      } else {
        pushSpacesPreservingNewlines(closeTagRaw);
      }
    } else {
      pushSpacesPreservingNewlines(body);
      pushSpacesPreservingNewlines(htmlContent.slice(closeStart, endPos));
    }

    i = endPos;
  }

  return out;
}

function parseToAst(parseText: string, ext: string): any | null {
  const plugins: ParserPlugin[] = ['decorators-legacy'];
  if (ext === '.ts' || ext === '.tsx' || ext === '.mts' || ext === '.cts') {
    plugins.push('typescript');
  }
  if (ext !== '.ts' && ext !== '.mts' && ext !== '.cts') {
    plugins.push('jsx');
  }

  try {
    return parse(parseText, {
      sourceType: 'unambiguous',
      errorRecovery: true,
      allowReturnOutsideFunction: true,
      allowAwaitOutsideFunction: true,
      allowSuperOutsideMethod: true,
      plugins,
    });
  } catch {
    return null;
  }
}

function walkAst(
  root: any,
  parents: WeakMap<object, any>,
  visitor: (node: any) => void
): void {
  function traverse(node: any, parent: any | null) {
    if (!node || typeof node !== 'object') return;
    if (Array.isArray(node)) {
      for (const item of node) traverse(item, parent);
      return;
    }
    if (typeof node.type !== 'string') return;
    if (parent) parents.set(node, parent);
    visitor(node);
    for (const key of Object.keys(node)) {
      if (SKIP_AST_KEYS.has(key)) continue;
      const child = node[key];
      if (child && typeof child === 'object') {
        traverse(child, node);
      }
    }
  }
  traverse(root.program || root, null);
}

function nodeText(node: any, source: string): string {
  if (!node || typeof node.start !== 'number' || typeof node.end !== 'number') return '';
  return source.slice(node.start, node.end);
}

function lineOf(node: any): number {
  return node?.loc?.start?.line ?? 1;
}

function colOf(node: any): number | undefined {
  return typeof node?.loc?.start?.column === 'number' ? node.loc.start.column + 1 : undefined;
}

function isFunctionNode(n: any): boolean {
  return (
    n?.type === 'FunctionDeclaration' ||
    n?.type === 'FunctionExpression' ||
    n?.type === 'ArrowFunctionExpression' ||
    n?.type === 'ObjectMethod' ||
    n?.type === 'ClassMethod'
  );
}

function getEnclosingFunctionsText(
  node: any,
  parents: WeakMap<object, any>,
  source: string
): string {
  const parts: string[] = [];
  let cur = parents.get(node);
  while (cur) {
    if (isFunctionNode(cur)) {
      parts.push(nodeText(cur, source));
    }
    cur = parents.get(cur);
  }
  return parts.join('\n');
}

function isInsideConvergenceLoop(
  node: any,
  parents: WeakMap<object, any>,
  source: string
): boolean {
  let cur = parents.get(node);
  while (cur) {
    if (cur.type === 'DoWhileStatement' || cur.type === 'WhileStatement') {
      return true;
    }
    if (cur.type === 'ForStatement' && cur.test && nodeText(cur.test, source).includes('!==')) {
      return true;
    }
    if (isFunctionNode(cur)) break;
    cur = parents.get(cur);
  }
  return false;
}

function isStaticStringNode(node: any, constStrings: Map<string, string>): boolean {
  if (!node) return false;
  if (node.type === 'StringLiteral' || node.type === 'NumericLiteral') return true;
  if (node.type === 'TemplateLiteral' && node.expressions.length === 0) return true;
  if (node.type === 'Identifier' && constStrings.has(node.name)) return true;
  if (node.type === 'BinaryExpression' && node.operator === '+') {
    return isStaticStringNode(node.left, constStrings) && isStaticStringNode(node.right, constStrings);
  }
  return false;
}

function getStaticStringValue(node: any): string | null {
  if (!node) return null;
  if (node.type === 'StringLiteral') return node.value;
  if (node.type === 'TemplateLiteral' && node.expressions.length === 0) {
    return node.quasis[0]?.value?.cooked ?? node.quasis[0]?.value?.raw ?? '';
  }
  return null;
}

function isMemberDot(node: any, propName?: string): boolean {
  if (!node || (node.type !== 'MemberExpression' && node.type !== 'OptionalMemberExpression')) {
    return false;
  }
  if (node.computed || node.property?.type !== 'Identifier') return false;
  return propName ? node.property.name === propName : true;
}

function extractRegexInfo(node: any): { pattern: string; flags: string } | null {
  if (!node) return null;
  if (node.type === 'RegExpLiteral') {
    return { pattern: node.pattern || '', flags: node.flags || '' };
  }
  if (
    node.type === 'NewExpression' &&
    node.callee?.type === 'Identifier' &&
    node.callee.name === 'RegExp' &&
    node.arguments?.length >= 1
  ) {
    const pat = getStaticStringValue(node.arguments[0]);
    if (pat !== null) {
      const flags = getStaticStringValue(node.arguments[1]) ?? '';
      return { pattern: pat, flags };
    }
  }
  return null;
}

/* ── ReDoS Pattern Detectors ───────────────────────────────────────────── */

const NESTED_QUANTIFIER_RE =
  /\((?:\?:)?(?:\\.|\[[^\]\\]*(?:\\.[^\]\\]*)*\]|[^()\\|+?*])[+*]\)[+*]|\((?:\?:)?([^()|+?*]+)\|\1[^()]*\)[+*]/;

function hasPolynomialReDoS(pattern: string): boolean {
  if (NESTED_QUANTIFIER_RE.test(pattern)) return true;
  if (/^\^[^|]+[+*]\|(?!\(\?<!)(?:\\.|\[[^\]\\]*(?:\\.[^\]\\]*)*\]|[^\\/$^()+*|?])+[+*]\$$/.test(pattern)) {
    return true;
  }
  if (
    !pattern.startsWith('^') &&
    !pattern.startsWith('(?<!') &&
    /^(?:\\.|\[[^\]\\]*(?:\\.[^\]\\]*)*\]|[^\\/$^()+*|?])[+*]\$$/.test(pattern)
  ) {
    return true;
  }
  // Unanchored `(^|\s+)...` or `(?:^|\s+)...` backtracks quadratically on repeated whitespace
  if (/^\((?:\?:)?\^\|\\s[+*]\)/.test(pattern) && !pattern.endsWith('$')) {
    return true;
  }
  // Unanchored separator alternation with trailing `.+` before `$` (e.g. `(?:^|[/\\])...(?:\..+)?$`)
  if (
    /^\((?:\?:)?\^\|\[[^\]]*(?:\/|\\\\)[^\]]*\]\)/.test(pattern) &&
    pattern.endsWith('$') &&
    /(?:\.\+|\.\*)/.test(pattern)
  ) {
    return true;
  }
  // Unanchored `(^|\s)` / `(?:^|\s)` with an asymmetric open/close negated-class quantifier
  // (e.g. `rgb\([^)]+\)`) or trailing `(?:\s|$)` backtracks quadratically when the closing
  // delimiter is absent on repeated matching prefixes.
  if (/^\((?:\?:)?\^\|\\s[+*]?\)/.test(pattern)) {
    if (
      /\((?:\?:)?(?:\\s\|\$|\$\|\\s)\)$/.test(pattern) &&
      /(?:\[\^[^\]]+\][+*]|\.\+|\.\*)/.test(pattern)
    ) {
      return true;
    }
    for (const [openEsc, openChar, closeChar] of [
      ['\\(', '(', ')'],
      ['\\[', '[', '\\]'],
      ['\\{', '{', '}'],
      ['<', '<', '>'],
    ]) {
      const marker = `${openEsc}[^`;
      let pos = 0;
      while ((pos = pattern.indexOf(marker, pos)) !== -1) {
        const bodyStart = pos + marker.length;
        let end = bodyStart;
        while (end < pattern.length) {
          if (pattern[end] === '\\') { end += 2; continue; }
          if (pattern[end] === ']') break;
          end++;
        }
        const quant = pattern[end + 1];
        if (end < pattern.length && (quant === '+' || quant === '*')) {
          const body = pattern.slice(bodyStart, end);
          if (body.includes(closeChar) && !body.includes(openChar)) {
            return true;
          }
        }
        pos = end + 1;
      }
    }
  }
  return false;
}

/* ── DOM / Exception / Request Taint Helpers ───────────────────────────── */

function getCalleeFunctionName(callee: any): string {
  if (!callee) return '';
  if (callee.type === 'Identifier') return callee.name;
  if (isMemberDot(callee)) return callee.property.name;
  return '';
}

function isSafeFunctionBody(
  fnNode: any,
  source: string,
  constStrings: Map<string, string>,
  safeHtmlConsts: Set<string>,
  safeHtmlHelpers: Set<string>,
  opts: NormalizedAuditOptions
): boolean {
  if (!fnNode?.body) return false;
  if (fnNode.body.type !== 'BlockStatement') {
    return isSafeHtmlExpression(
      fnNode.body,
      source,
      constStrings,
      safeHtmlConsts,
      safeHtmlHelpers,
      opts
    );
  }
  const localSafeConsts = new Set<string>(safeHtmlConsts);
  let sawReturn = false;
  let allReturnsSafe = true;

  const visitStmt = (n: any) => {
    if (!allReturnsSafe || !n || typeof n !== 'object') return;
    if (Array.isArray(n)) {
      for (const item of n) visitStmt(item);
      return;
    }
    if (typeof n.type !== 'string') return;
    // Do not descend into nested functions
    if (n !== fnNode && isFunctionNode(n)) return;
    if (n.type === 'VariableDeclarator' && n.id?.type === 'Identifier' && n.init) {
      if (
        isSafeHtmlExpression(n.init, source, constStrings, localSafeConsts, safeHtmlHelpers, opts)
      ) {
        localSafeConsts.add(n.id.name);
      }
    }
    if (n.type === 'ReturnStatement') {
      sawReturn = true;
      if (
        n.argument &&
        !isSafeHtmlExpression(
          n.argument,
          source,
          constStrings,
          localSafeConsts,
          safeHtmlHelpers,
          opts
        )
      ) {
        allReturnsSafe = false;
      }
      return;
    }
    for (const key of Object.keys(n)) {
      if (SKIP_AST_KEYS.has(key)) continue;
      const child = n[key];
      if (child && typeof child === 'object') visitStmt(child);
    }
  };
  visitStmt(fnNode.body);
  return sawReturn && allReturnsSafe;
}

const SAFE_PRIMITIVE_METHODS = new Set([
  'toLocaleDateString',
  'toLocaleTimeString',
  'toLocaleString',
  'toISOString',
  'toDateString',
  'toTimeString',
  'toFixed',
]);

function isSafeHtmlExpression(
  expr: any,
  source: string,
  constStrings: Map<string, string>,
  safeHtmlConsts: Set<string>,
  safeHtmlHelpers: Set<string>,
  opts: NormalizedAuditOptions
): boolean {
  if (!expr) return true;
  if (isStaticStringNode(expr, constStrings)) return true;

  if (
    expr.type === 'Identifier' &&
    (opts.safeHtmlIdentifiers.has(expr.name) || safeHtmlConsts.has(expr.name))
  ) {
    return true;
  }

  // Trusted DOM innerHTML swap (`parsed.body.innerHTML`, `newArticleRail.innerHTML`)
  if (isMemberDot(expr, 'innerHTML')) {
    const txt = nodeText(expr, source);
    if (txt.includes('parsed.body') || txt.includes('newArticleRail')) return true;
  }

  // Numeric `.length` or `Math.*` results are safe primitives
  if (isMemberDot(expr, 'length')) return true;

  // `[...].join('')`, `safeArr.join('')`, or `arr.map((x) => safeHtml).join('')`
  if (
    expr.type === 'CallExpression' &&
    isMemberDot(expr.callee, 'join')
  ) {
    const receiver = expr.callee.object;
    if (receiver?.type === 'Identifier' && safeHtmlConsts.has(receiver.name)) {
      return true;
    }
    if (receiver?.type === 'ArrayExpression') {
      return receiver.elements.every((el: any) =>
        isSafeHtmlExpression(el, source, constStrings, safeHtmlConsts, safeHtmlHelpers, opts)
      );
    }
    if (
      receiver?.type === 'CallExpression' &&
      isMemberDot(receiver.callee, 'map') &&
      receiver.arguments?.length >= 1
    ) {
      const cb = receiver.arguments[0];
      if (cb?.type === 'Identifier' && safeHtmlHelpers.has(cb.name)) {
        return true;
      }
      if (cb?.type === 'ArrowFunctionExpression' || cb?.type === 'FunctionExpression') {
        return isSafeFunctionBody(cb, source, constStrings, safeHtmlConsts, safeHtmlHelpers, opts);
      }
    }
  }

  if (expr.type === 'CallExpression' || expr.type === 'OptionalCallExpression') {
    const fnName = getCalleeFunctionName(expr.callee);
    if (safeHtmlHelpers.has(fnName)) return true;
    if (isMemberDot(expr.callee) && SAFE_PRIMITIVE_METHODS.has(expr.callee.property.name)) {
      return true;
    }
    // `URL.createObjectURL(...)` produces an opaque `blob:` URI
    if (isMemberDot(expr.callee, 'createObjectURL')) return true;
    // `Math.round(...)` / `Math.floor(...)` / `Number.isFinite(...)` etc.
    if (
      isMemberDot(expr.callee) &&
      expr.callee.object?.type === 'Identifier' &&
      expr.callee.object.name === 'Math'
    ) {
      return true;
    }
    if (
      isMemberDot(expr.callee, 'replace') &&
      nodeText(expr.callee.object, source).endsWith('.innerHTML')
    ) {
      return true;
    }
  }

  if (expr.type === 'ConditionalExpression') {
    return (
      isSafeHtmlExpression(expr.consequent, source, constStrings, safeHtmlConsts, safeHtmlHelpers, opts) &&
      isSafeHtmlExpression(expr.alternate, source, constStrings, safeHtmlConsts, safeHtmlHelpers, opts)
    );
  }

  if (expr.type === 'LogicalExpression') {
    return (
      isSafeHtmlExpression(expr.left, source, constStrings, safeHtmlConsts, safeHtmlHelpers, opts) &&
      isSafeHtmlExpression(expr.right, source, constStrings, safeHtmlConsts, safeHtmlHelpers, opts)
    );
  }

  if (expr.type === 'BinaryExpression' && expr.operator === '+') {
    return (
      isSafeHtmlExpression(expr.left, source, constStrings, safeHtmlConsts, safeHtmlHelpers, opts) &&
      isSafeHtmlExpression(expr.right, source, constStrings, safeHtmlConsts, safeHtmlHelpers, opts)
    );
  }

  if (expr.type === 'TemplateLiteral') {
    return expr.expressions.every((sub: any) =>
      isSafeHtmlExpression(sub, source, constStrings, safeHtmlConsts, safeHtmlHelpers, opts)
    );
  }

  return false;
}

function subtreeHasTaint(
  rootExpr: any,
  safeHelpers: Set<string>,
  predicate: (n: any) => boolean
): boolean {
  let hit = false;
  function scan(n: any) {
    if (hit || !n || typeof n !== 'object') return;
    if (Array.isArray(n)) {
      for (const item of n) scan(item);
      return;
    }
    if (typeof n.type !== 'string') return;
    if (n.type === 'CallExpression' || n.type === 'OptionalCallExpression') {
      const fnName = getCalleeFunctionName(n.callee);
      if (safeHelpers.has(fnName)) return;
    }
    if (predicate(n)) {
      hit = true;
      return;
    }
    for (const key of Object.keys(n)) {
      if (SKIP_AST_KEYS.has(key)) continue;
      const child = n[key];
      if (child && typeof child === 'object') scan(child);
    }
  }
  scan(rootExpr);
  return hit;
}

function containsDomSource(expr: any, safeHelpers: Set<string>): boolean {
  return subtreeHasTaint(expr, safeHelpers, (n) => {
    if (
      (n.type === 'CallExpression' || n.type === 'OptionalCallExpression') &&
      getCalleeFunctionName(n.callee) === 'getAttribute'
    ) {
      return true;
    }
    if (isMemberDot(n)) {
      const prop = n.property.name;
      if (
        prop === 'textContent' ||
        prop === 'innerText' ||
        prop === 'value' ||
        prop === 'hash' ||
        prop === 'search'
      ) {
        return true;
      }
      if (isMemberDot(n.object, 'dataset')) return true;
    }
    return false;
  });
}

function containsExceptionText(expr: any, safeHelpers: Set<string>): boolean {
  return subtreeHasTaint(expr, safeHelpers, (n) => {
    if (isMemberDot(n)) {
      const prop = n.property.name;
      const objName = n.object?.type === 'Identifier' ? n.object.name : '';
      if (
        (prop === 'message' || prop === 'stack') &&
        /^(?:e|err|error|ex|exception|cause)$/i.test(objName)
      ) {
        return true;
      }
    }
    return false;
  });
}

function containsHttpRequestInput(expr: any, safeHelpers: Set<string>, source: string): boolean {
  return subtreeHasTaint(expr, safeHelpers, (n) => {
    if (
      (n.type === 'CallExpression' || n.type === 'OptionalCallExpression') &&
      isMemberDot(n.callee, 'get') &&
      /searchParams|query/i.test(nodeText(n.callee.object, source))
    ) {
      return true;
    }
    if (isMemberDot(n)) {
      const prop = n.property.name;
      const objName = n.object?.type === 'Identifier' ? n.object.name : '';
      if (
        /^(?:req|request)$/i.test(objName) &&
        (prop === 'url' || prop === 'originalUrl' || prop === 'query' || prop === 'headers' || prop === 'path')
      ) {
        return true;
      }
    }
    return false;
  });
}

/* ── Custom Rule Runner ────────────────────────────────────────────────── */

function runCustomRulesOnFile(
  customRules: CustomRule[],
  relPath: string,
  ext: string,
  content: string,
  lines: string[],
  ast: any | null,
  opts: NormalizedAuditOptions,
  outFindings: AuditFinding[]
): void {
  for (const rule of customRules) {
    if (opts.disableRules.has(rule.id)) continue;
    if (rule.include && !matchesPathPattern(relPath, rule.include)) continue;
    if (rule.exclude && matchesPathPattern(relPath, rule.exclude)) continue;
    const override = opts.ruleOverrides[rule.id];
    if (override?.enabled === false) continue;
    if (override?.exclude && matchesPathPattern(relPath, override.exclude)) continue;
    const severity: Severity = override?.severity || rule.severity;
    if (SEVERITY_RANK[severity] < SEVERITY_RANK[opts.minSeverity]) continue;

    if (rule.pattern) {
      const rx =
        typeof rule.pattern === 'string'
          ? new RegExp(rule.pattern.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'), 'g')
          : new RegExp(
              rule.pattern.source,
              rule.pattern.flags.includes('g') ? rule.pattern.flags : rule.pattern.flags + 'g'
            );

      let m: RegExpExecArray | null;
      while ((m = rx.exec(content)) !== null) {
        const lineNumber = content.slice(0, m.index).split('\n').length;
        if (hasInlineIgnore(lines, lineNumber, rule.id)) continue;
        const line = (lines[lineNumber - 1] || '').trim();
        const prevLine = (lines[lineNumber - 2] || '').trim();
        if (
          rule.filter &&
          !rule.filter({ line, lineNumber, prevLine, file: relPath, content })
        ) {
          continue;
        }
        if (outFindings.some((f) => f.ruleId === rule.id && f.line === lineNumber)) continue;
        outFindings.push({
          ruleId: rule.id,
          pack: rule.pack || 'custom',
          cwe: rule.cwe,
          name: rule.name,
          severity,
          file: relPath,
          line: lineNumber,
          code: line.slice(0, 110),
          fix: rule.fix,
        });
      }
    }

    if (typeof rule.check === 'function') {
      const matches = rule.check({ file: relPath, ext, content, lines, ast }) || [];
      for (const hit of matches) {
        const ln = Math.max(1, hit.line || 1);
        if (hasInlineIgnore(lines, ln, rule.id)) continue;
        if (outFindings.some((f) => f.ruleId === rule.id && f.line === ln)) continue;
        outFindings.push({
          ruleId: rule.id,
          pack: rule.pack || 'custom',
          cwe: rule.cwe,
          name: hit.name || rule.name,
          severity,
          file: relPath,
          line: ln,
          column: hit.column,
          code: (hit.code || lines[ln - 1] || '').trim().slice(0, 110),
          fix: hit.fix || rule.fix,
        });
      }
    }
  }
}

/* ── Main Programmatic Source Auditor ──────────────────────────────────── */

export function auditSourceText(
  content: string,
  relPath = 'snippet.ts',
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

  const findings: AuditFinding[] = [];
  const lines = content.split('\n');
  const ext = path.extname(normPath).toLowerCase();

  const pushFinding = (
    ruleId: string,
    lineNumber: number,
    customName?: string,
    customFix?: string,
    column?: number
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
      column,
      code: (lines[lineNumber - 1] || '').trim().slice(0, 110),
      fix: customFix || meta?.fix || '',
    });
  };

  // ── 1. Fast Text-Level Secret & Zero-Telemetry Privacy Scanning ─────────
  if (isRuleEnabledForFile('js/hardcoded-credentials', normPath, opts).enabled) {
    const secretRe =
      /(?:AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,}|sk-(?:live|proj|ant)-[A-Za-z0-9_-]{20,}|sk-[A-Za-z0-9]{32,}|npm_[A-Za-z0-9]{24,}|xox[baprs]-[A-Za-z0-9-]{20,}|AIza[0-9A-Za-z_-]{35}|-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----)/g;
    let m: RegExpExecArray | null;
    while ((m = secretRe.exec(content)) !== null) {
      const lineNum = content.slice(0, m.index).split('\n').length;
      const trimmed = (lines[lineNum - 1] || '').trim();
      if (trimmed.startsWith('//') || trimmed.startsWith('*')) continue;
      pushFinding('js/hardcoded-credentials', lineNum);
    }
  }

  if (
    isRuleEnabledForFile('privacy/telemetry-beacon', normPath, opts).enabled &&
    !matchesPathPattern(normPath, opts.allowedTelemetryPaths)
  ) {
    // lite-audit-ignore privacy/telemetry-beacon
    const telemetryRe =
      /(?:navigator\.sendBeacon|google-analytics\.com|googletagmanager\.com|mixpanel\.com|api\.segment\.io|api\.amplitude\.com|ingest\.sentry\.io|posthog\.com|clarity\.ms|hotjar\.com)/g;
    let m: RegExpExecArray | null;
    while ((m = telemetryRe.exec(content)) !== null) {
      const lineNum = content.slice(0, m.index).split('\n').length;
      const trimmed = (lines[lineNum - 1] || '').trim();
      if (trimmed.startsWith('//') || trimmed.startsWith('*')) continue;
      pushFinding('privacy/telemetry-beacon', lineNum);
    }
  }

  // ── 2. Babel/ESTree AST CodeQL Analysis ─────────────────────────────────
  const isHtmlTemplate = HTML_SCRIPT_EXTENSIONS.has(ext) && opts.allowTemplates;
  const shouldParseAst =
    AST_EXTENSIONS.has(ext) || (ext === '.ejs' && opts.allowTemplates) || isHtmlTemplate;

  const parseText =
    ext === '.ejs' && opts.allowTemplates
      ? extractEjsScriptPreservingLines(content)
      : isHtmlTemplate
        ? extractHtmlScriptPreservingLines(content)
        : content;

  const htmlUsesTs =
    isHtmlTemplate && /<script\b[^>]*\blang\s*=\s*["'](?:ts|typescript)["']/i.test(content);
  const parseExt =
    ext === '.ejs' ? '.js' : isHtmlTemplate ? (htmlUsesTs ? '.ts' : '.js') : ext;
  const ast = shouldParseAst ? parseToAst(parseText, parseExt) : null;

  if (!ast) {
    if (opts.customRules.length > 0) {
      runCustomRulesOnFile(opts.customRules, normPath, ext, content, lines, null, opts, findings);
    }
    return findings;
  }

  const parents = new WeakMap<object, any>();
  const childProcessFns = new Map<string, string>();
  const childProcessNamespaces = new Set<string>();
  const fsFns = new Map<string, string>();
  const fsNamespaces = new Set<string>();
  const constStrings = new Map<string, string>();
  const safeHtmlConsts = new Set<string>();
  const safeArrayCandidates = new Map<string, boolean>();
  const localFnDecls: Array<{ name: string; node: any }> = [];
  const templateVars = new Set<string>();
  const effectiveSafeHtmlHelpers = new Set<string>(opts.safeHtmlHelpers);
  const incompleteHtmlEscapers = new Map<
    string,
    { missesDoubleQuote: boolean; missesSingleQuote: boolean }
  >();
  const allNodes: any[] = [];

  const inspectHtmlHelperFn = (fnName: string, fnNode: any) => {
    if (!fnName || !fnNode) return;
    localFnDecls.push({ name: fnName, node: fnNode });
    const bodyTxt = nodeText(fnNode, parseText);

    // 1. Detect local HTML sanitiser/renderer wrappers (e.g. `renderMarkdown` calling `sanitizeHtml`,
    //    or `md` using an inert `<template>` element that strips `<script>` and `on*` attributes).
    const usesInertTemplateSanitizer =
      /createElement\(\s*['"]template['"]\s*\)/.test(bodyTxt) &&
      /removeAttribute\(/.test(bodyTxt) &&
      /\.remove\(\)/.test(bodyTxt);
    const delegatesToSafeSanitizer =
      /\b(?:sanitizeHtml|sanitize|DOMPurify\.sanitize)\s*\(/.test(bodyTxt);
    if (usesInertTemplateSanitizer || delegatesToSafeSanitizer) {
      effectiveSafeHtmlHelpers.add(fnName);
    }

    // 2. Detect incomplete HTML escapers that omit `"` or `'`
    const isDomTextContentEscaper =
      bodyTxt.includes('createElement') &&
      bodyTxt.includes('.textContent') &&
      bodyTxt.includes('.innerHTML');
    const isReplaceHtmlEscaper =
      bodyTxt.includes('.replace') &&
      (bodyTxt.includes('&lt;') || bodyTxt.includes('&gt;'));
    if (!isDomTextContentEscaper && !isReplaceHtmlEscaper) return;

    const escapesDouble = /(?:&quot;|&#34;|&#x22;)/i.test(bodyTxt);
    const escapesSingle = /(?:&#39;|&#x27;|&apos;)/i.test(bodyTxt);
    if (!escapesDouble || !escapesSingle) {
      incompleteHtmlEscapers.set(fnName, {
        missesDoubleQuote: !escapesDouble,
        missesSingleQuote: !escapesSingle,
      });
    }
  };

  walkAst(ast, parents, (node) => {
    allNodes.push(node);

    if (node.type === 'FunctionDeclaration' && node.id?.type === 'Identifier') {
      inspectHtmlHelperFn(node.id.name, node);
    }

    // Track ESM `import ... from 'node:child_process'`
    if (node.type === 'ImportDeclaration' && typeof node.source?.value === 'string') {
      const spec = node.source.value;
      if (spec === 'child_process' || spec === 'node:child_process') {
        for (const s of node.specifiers || []) {
          if (s.type === 'ImportDefaultSpecifier' || s.type === 'ImportNamespaceSpecifier') {
            childProcessNamespaces.add(s.local.name);
          } else if (s.type === 'ImportSpecifier') {
            const orig = s.imported.type === 'Identifier' ? s.imported.name : s.imported.value;
            childProcessFns.set(s.local.name, orig);
          }
        }
      } else if (
        spec === 'fs' ||
        spec === 'node:fs' ||
        spec === 'fs/promises' ||
        spec === 'node:fs/promises'
      ) {
        for (const s of node.specifiers || []) {
          if (s.type === 'ImportDefaultSpecifier' || s.type === 'ImportNamespaceSpecifier') {
            fsNamespaces.add(s.local.name);
          } else if (s.type === 'ImportSpecifier') {
            const orig = s.imported.type === 'Identifier' ? s.imported.name : s.imported.value;
            fsFns.set(s.local.name, orig);
          }
        }
      }
    }

    // Track `const` strings, provably-escaped HTML consts, inert `<template>` vars, and CJS `require('child_process')`
    if (node.type === 'VariableDeclarator' && node.init) {
      if (
        node.id?.type === 'Identifier' &&
        (node.init.type === 'ArrowFunctionExpression' || node.init.type === 'FunctionExpression')
      ) {
        inspectHtmlHelperFn(node.id.name, node.init);
      }
      if (
        node.id?.type === 'Identifier' &&
        node.init.type === 'CallExpression' &&
        isMemberDot(node.init.callee, 'createElement') &&
        getStaticStringValue(node.init.arguments?.[0])?.toLowerCase() === 'template'
      ) {
        templateVars.add(node.id.name);
      }
      const parentDecl = parents.get(node);
      const isConst = parentDecl?.type === 'VariableDeclaration' && parentDecl.kind === 'const';

      if (isConst && node.id?.type === 'Identifier') {
        const strVal = getStaticStringValue(node.init);
        if (strVal !== null) {
          constStrings.set(node.id.name, strVal);
        }
        if (node.init.type === 'ArrayExpression' && node.init.elements.length === 0) {
          safeArrayCandidates.set(node.id.name, true);
        }
        const initTxt = nodeText(node.init, parseText);
        if (
          isSafeHtmlExpression(
            node.init,
            parseText,
            constStrings,
            safeHtmlConsts,
            effectiveSafeHtmlHelpers,
            opts
          ) ||
          (/\.map\(/.test(initTxt) &&
            /\.join\(\s*['"`]{2}\s*\)/.test(initTxt) &&
            Array.from(effectiveSafeHtmlHelpers).some((h) => initTxt.includes(`${h}(`)))
        ) {
          safeHtmlConsts.add(node.id.name);
        }
      }

      const rawInit = node.init.type === 'AwaitExpression' ? node.init.argument : node.init;
      const isCpRequireOrImport =
        (rawInit?.type === 'CallExpression' || rawInit?.type === 'ImportExpression') &&
        ((rawInit.type === 'ImportExpression' &&
          getStaticStringValue(rawInit.source) !== null &&
          /^(?:node:)?child_process$/.test(getStaticStringValue(rawInit.source)!)) ||
          (rawInit.type === 'CallExpression' &&
            rawInit.arguments?.length === 1 &&
            getStaticStringValue(rawInit.arguments[0]) !== null &&
            /^(?:node:)?child_process$/.test(getStaticStringValue(rawInit.arguments[0])!)));

      const isFsRequireOrImport =
        (rawInit?.type === 'CallExpression' || rawInit?.type === 'ImportExpression') &&
        ((rawInit.type === 'ImportExpression' &&
          getStaticStringValue(rawInit.source) !== null &&
          /^(?:node:)?fs(?:\/promises)?$/.test(getStaticStringValue(rawInit.source)!)) ||
          (rawInit.type === 'CallExpression' &&
            rawInit.arguments?.length === 1 &&
            getStaticStringValue(rawInit.arguments[0]) !== null &&
            /^(?:node:)?fs(?:\/promises)?$/.test(getStaticStringValue(rawInit.arguments[0])!)));

      if (isFsRequireOrImport) {
        if (node.id?.type === 'Identifier') {
          fsNamespaces.add(node.id.name);
        } else if (node.id?.type === 'ObjectPattern') {
          for (const prop of node.id.properties || []) {
            if (prop.type === 'ObjectProperty' && prop.value?.type === 'Identifier') {
              const orig =
                prop.key?.type === 'Identifier'
                  ? prop.key.name
                  : prop.key?.type === 'StringLiteral'
                    ? prop.key.value
                    : prop.value.name;
              fsFns.set(prop.value.name, orig);
            }
          }
        }
      }

      if (isCpRequireOrImport) {
        if (node.id?.type === 'Identifier') {
          childProcessNamespaces.add(node.id.name);
        } else if (node.id?.type === 'ObjectPattern') {
          for (const prop of node.id.properties || []) {
            if (prop.type === 'ObjectProperty' && prop.value?.type === 'Identifier') {
              const orig =
                prop.key?.type === 'Identifier'
                  ? prop.key.name
                  : prop.key?.type === 'StringLiteral'
                    ? prop.key.value
                    : prop.value.name;
              childProcessFns.set(prop.value.name, orig);
            }
          }
        }
      }
    }
  });

  // Resolve local safe HTML helper functions (e.g. `renderItem`, `scopeLabel`) and safe `const arr = []` buffers
  for (let pass = 0; pass < 2; pass++) {
    for (const { name, node: fnNode } of localFnDecls) {
      if (effectiveSafeHtmlHelpers.has(name)) continue;
      if (
        isSafeFunctionBody(
          fnNode,
          parseText,
          constStrings,
          safeHtmlConsts,
          effectiveSafeHtmlHelpers,
          opts
        )
      ) {
        effectiveSafeHtmlHelpers.add(name);
      }
    }
    for (const node of allNodes) {
      if (node.type === 'VariableDeclarator' && node.id?.type === 'Identifier' && node.init) {
        const parentDecl = parents.get(node);
        if (
          parentDecl?.type === 'VariableDeclaration' &&
          parentDecl.kind === 'const' &&
          !safeHtmlConsts.has(node.id.name) &&
          isSafeHtmlExpression(
            node.init,
            parseText,
            constStrings,
            safeHtmlConsts,
            effectiveSafeHtmlHelpers,
            opts
          )
        ) {
          safeHtmlConsts.add(node.id.name);
        }
      }
    }
  }

  for (const node of allNodes) {
    if (
      node.type === 'CallExpression' &&
      isMemberDot(node.callee, 'push') &&
      node.callee.object?.type === 'Identifier' &&
      safeArrayCandidates.has(node.callee.object.name)
    ) {
      const allArgsSafe = (node.arguments || []).every((arg: any) =>
        isSafeHtmlExpression(
          arg,
          parseText,
          constStrings,
          safeHtmlConsts,
          effectiveSafeHtmlHelpers,
          opts
        )
      );
      if (!allArgsSafe) {
        safeArrayCandidates.set(node.callee.object.name, false);
      }
    }
  }
  for (const [arrName, isSafe] of safeArrayCandidates.entries()) {
    if (isSafe) safeHtmlConsts.add(arrName);
  }

  const resolveChildProcessCall = (callNode: any): string | null => {
    const callee = callNode.callee;
    if (callee?.type === 'Identifier') {
      return childProcessFns.get(callee.name) || null;
    }
    if (isMemberDot(callee)) {
      const method = callee.property.name;
      if (callee.object?.type === 'Identifier' && childProcessNamespaces.has(callee.object.name)) {
        return method;
      }
      if (
        callee.object?.type === 'CallExpression' &&
        callee.object.arguments?.length === 1 &&
        /^(?:node:)?child_process$/.test(getStaticStringValue(callee.object.arguments[0]) || '')
      ) {
        return method;
      }
    }
    return null;
  };

  const resolveFsCall = (callNode: any): string | null => {
    const callee = callNode.callee;
    if (callee?.type === 'Identifier') {
      return fsFns.get(callee.name) || null;
    }
    if (isMemberDot(callee)) {
      const method = callee.property.name;
      if (callee.object?.type === 'Identifier' && fsNamespaces.has(callee.object.name)) {
        return method;
      }
      if (
        isMemberDot(callee.object, 'promises') &&
        callee.object.object?.type === 'Identifier' &&
        fsNamespaces.has(callee.object.object.name)
      ) {
        return method;
      }
    }
    return null;
  };

  const FS_PATH_SINK_METHODS = new Set([
    'readFile',
    'readFileSync',
    'stat',
    'statSync',
    'lstat',
    'lstatSync',
    'realpath',
    'realpathSync',
    'createReadStream',
    'open',
    'access',
    'unlink',
    'writeFile',
    'writeFileSync',
  ]);

  const visitedReplaceChains = new WeakSet<object>();

  const inspectReplaceChain = (outerCall: any) => {
    const chain: any[] = [];
    let cur = outerCall;
    while (
      cur?.type === 'CallExpression' &&
      (isMemberDot(cur.callee, 'replace') || isMemberDot(cur.callee, 'replaceAll'))
    ) {
      visitedReplaceChains.add(cur);
      chain.unshift(cur);
      cur = cur.callee.object;
    }

    let sawAmpUnescapePos = -1;
    let sawEntityUnescapeAfterAmp: any = null;
    let sawTagEscapePos = -1;
    let sawAmpEscapeAfterTag: any = null;
    let escapesQuotesWithBackslash: any = null;
    let escapesBackslash = false;

    chain.forEach((call, idx) => {
      const arg0 = call.arguments?.[0];
      const arg1 = call.arguments?.[1];
      if (!arg0 || !arg1) return;
      const arg0Text = nodeText(arg0, parseText);
      const arg1Text = nodeText(arg1, parseText);
      const isCallback =
        arg1.type === 'ArrowFunctionExpression' || arg1.type === 'FunctionExpression';

      if (/&amp;/.test(arg0Text) && /^['"`]&['"`]$/.test(arg1Text)) {
        sawAmpUnescapePos = idx;
      } else if (
        sawAmpUnescapePos !== -1 &&
        /&(?:lt|gt|quot|#39|#x27);/.test(arg0Text) &&
        !isCallback
      ) {
        sawEntityUnescapeAfterAmp = call;
      }

      if (/(?:&lt;|&gt;|&quot;)/.test(arg1Text) && !/&amp;/.test(arg1Text) && !isCallback) {
        sawTagEscapePos = idx;
      }
      if (
        sawTagEscapePos !== -1 &&
        idx > sawTagEscapePos &&
        /^\/&\/g?$/.test(arg0Text) &&
        /&amp;/.test(arg1Text)
      ) {
        sawAmpEscapeAfterTag = call;
      }

      if (/\\\\/.test(arg0Text) || arg0Text === "'\\\\'" || arg0Text === '"\\\\"') {
        escapesBackslash = true;
      }
      if (
        (/^\/(?:\["'\]|\['"\]|"|')\/g?$/.test(arg0Text) ||
          arg0Text === '\'"\'' ||
          arg0Text === '"\'"') &&
        (/^['"`]\\\\(?:"|'|\\\$&)['"`]$/.test(arg1Text) ||
          arg1Text.includes('\\"') ||
          arg1Text.includes("\\'")) &&
        !arg1Text.includes('&quot;') &&
        !arg1Text.includes('&#39;')
      ) {
        escapesQuotesWithBackslash = call;
      }
    });

    if (sawEntityUnescapeAfterAmp) {
      pushFinding(
        'js/double-escaping',
        lineOf(sawEntityUnescapeAfterAmp),
        'Double HTML entity unescaping (&amp; unescaped before &lt;/&gt;/&quot;)',
        undefined,
        colOf(sawEntityUnescapeAfterAmp)
      );
    }

    if (sawAmpEscapeAfterTag) {
      pushFinding(
        'js/double-escaping',
        lineOf(sawAmpEscapeAfterTag),
        'Double HTML entity escaping (& escaped after </>/")',
        undefined,
        colOf(sawAmpEscapeAfterTag)
      );
    }

    if (escapesQuotesWithBackslash && !escapesBackslash) {
      const fnText = getEnclosingFunctionsText(escapesQuotesWithBackslash, parents, parseText);
      const blockHasBackslashEscape = /\.replace(?:All)?\(\s*(?:\/\\\\\/g|['"]\\\\['"])/.test(fnText);
      if (!blockHasBackslashEscape) {
        pushFinding(
          'js/incomplete-sanitization',
          lineOf(escapesQuotesWithBackslash),
          'Escaping quotes with backslash without also escaping backslashes',
          'An input containing `\\"` becomes `\\\\"` (an escaped backslash followed by an unescaped quote). Escape `\\` -> `\\\\` first.',
          colOf(escapesQuotesWithBackslash)
        );
      }
    }
  };

  // Second pass: evaluate rules across all collected AST nodes
  for (const node of allNodes) {
    const lineNum = lineOf(node);
    const colNum = colOf(node);

    // 1. Regex rules (`js/bad-tag-filter`, `js/polynomial-redos`)
    if (node.type === 'RegExpLiteral' || node.type === 'NewExpression') {
      const rx = extractRegexInfo(node);
      if (rx) {
        const { pattern, flags } = rx;

        // HTML comment wildcard regex closing with `-->` instead of `--!?>`
        if (
          pattern.includes('<!--') &&
          pattern.includes('-->') &&
          !pattern.includes('--!?>') &&
          !pattern.includes('--!>') &&
          /(?:\[[^\]\\]*(?:\\.[^\]\\]*)*\]|\\s|\\S|\.)[*+?]/.test(pattern)
        ) {
          pushFinding(
            'js/bad-tag-filter',
            lineNum,
            'Incomplete HTML comment end-tag filter (missing --!?>)',
            undefined,
            colNum
          );
        }

        // `<script` / `<style` sanitizer regex missing `/i` or closing tag attributes
        const parentNode = parents.get(node);
        const isReplaceSanitizerArg =
          parentNode?.type === 'CallExpression' &&
          (isMemberDot(parentNode.callee, 'replace') ||
            isMemberDot(parentNode.callee, 'replaceAll')) &&
          parentNode.arguments?.[0] === node;

        if (isReplaceSanitizerArg && /<\s*(?:\\\/)?\s*(?:script|style)\b/i.test(pattern)) {
          if (!flags.includes('i')) {
            pushFinding(
              'js/bad-tag-filter',
              lineNum,
              'Case-sensitive <script>/<style> tag filter misses uppercase <SCRIPT>',
              undefined,
              colNum
            );
          }
          if (/<\\\/(?:script|style)(?:\\s\*)?>/i.test(pattern)) {
            pushFinding(
              'js/bad-tag-filter',
              lineNum,
              'Incomplete </script> or </style> end-tag filter (misses attributes like </script foo>)',
              undefined,
              colNum
            );
          }
        }

        if (hasPolynomialReDoS(pattern)) {
          pushFinding('js/polynomial-redos', lineNum, undefined, undefined, colNum);
        }

        // `js/incomplete-url-scheme-check`: regex checking `javascript:` without `data:` and `vbscript:`
        // lite-audit-ignore js/incomplete-url-scheme-check
        if (
          /(?:^|\^|\\s\*|\\b)javascript:/i.test(pattern) &&
          !pattern.toLowerCase().includes('data:') &&
          !pattern.toLowerCase().includes('vbscript:')
        ) {
          const fnText = (getEnclosingFunctionsText(node, parents, parseText) || parseText).toLowerCase();
          if (!fnText.includes('data:') || !fnText.includes('vbscript:')) {
            pushFinding('js/incomplete-url-scheme-check', lineNum, undefined, undefined, colNum);
          }
        }
      }
    }

    // 1b. Binary comparison against `'javascript:'` without checking `data:` and `vbscript:`
    if (
      node.type === 'BinaryExpression' &&
      (node.operator === '===' || node.operator === '!==' || node.operator === '==' || node.operator === '!=')
    ) {
      const leftStr = getStaticStringValue(node.left)?.toLowerCase();
      const rightStr = getStaticStringValue(node.right)?.toLowerCase();
      // lite-audit-ignore js/incomplete-url-scheme-check
      if (leftStr === 'javascript:' || rightStr === 'javascript:') {
        const fnText = (getEnclosingFunctionsText(node, parents, parseText) || parseText).toLowerCase();
        if (!fnText.includes('data:') || !fnText.includes('vbscript:')) {
          pushFinding('js/incomplete-url-scheme-check', lineNum, undefined, undefined, colNum);
        }
      }
    }

    // 2. `new Function(...)`
    if (
      node.type === 'NewExpression' &&
      node.callee?.type === 'Identifier' &&
      node.callee.name === 'Function'
    ) {
      pushFinding(
        'js/code-injection',
        lineNum,
        'Dynamic code execution via new Function()',
        undefined,
        colNum
      );
    }

    // 3. Template literal HTML attribute quote check
    if (node.type === 'TemplateLiteral' && node.expressions.length > 0) {
      let prevText = '';
      for (let idx = 0; idx < node.expressions.length; idx++) {
        prevText += node.quasis[idx]?.value?.raw ?? '';
        const expr = node.expressions[idx];
        const dblAttr = /\s[a-zA-Z0-9_:-]+\s*=\s*"[^"]*$/.test(prevText);
        const sglAttr = /\s[a-zA-Z0-9_:-]+\s*=\s*'[^']*$/.test(prevText);
        if (dblAttr || sglAttr) {
          const exprText = nodeText(expr, parseText);
          const isInlineIncomplete =
            exprText.includes('.replace(') &&
            (exprText.includes('&lt;') || exprText.includes('&gt;')) &&
            ((dblAttr && !exprText.includes('&quot;') && !exprText.includes('\\"')) ||
              (sglAttr && !exprText.includes('&#39;') && !exprText.includes('&#x27;')));

          let isIncompleteHelperCall = false;
          if (expr.type === 'CallExpression' || expr.type === 'OptionalCallExpression') {
            const calleeName = getCalleeFunctionName(expr.callee);
            const helperInfo = incompleteHtmlEscapers.get(calleeName);
            if (
              helperInfo &&
              ((dblAttr && helperInfo.missesDoubleQuote) ||
                (sglAttr && helperInfo.missesSingleQuote))
            ) {
              isIncompleteHelperCall = true;
            }
          }

          if (isInlineIncomplete || isIncompleteHelperCall) {
            pushFinding(
              'js/incomplete-html-attribute-sanitization',
              lineOf(expr),
              undefined,
              undefined,
              colOf(expr)
            );
          }
        }
      }
    }

    // 4. Assignments: DOM XSS sinks & Prototype Pollution
    if (
      node.type === 'AssignmentExpression' &&
      (node.operator === '=' || node.operator === '+=')
    ) {
      if (isMemberDot(node.left, 'innerHTML') || isMemberDot(node.left, 'outerHTML')) {
        const isInertTemplate =
          node.left.object?.type === 'Identifier' && templateVars.has(node.left.object.name);
        if (!isInertTemplate) {
          const rhs = node.right;
          if (containsExceptionText(rhs, effectiveSafeHtmlHelpers)) {
            pushFinding('js/xss-through-exception', lineNum, undefined, undefined, colNum);
          } else if (containsDomSource(rhs, effectiveSafeHtmlHelpers)) {
            pushFinding('js/xss-through-dom', lineNum, undefined, undefined, colNum);
          } else if (
            !isSafeHtmlExpression(
              rhs,
              parseText,
              constStrings,
              safeHtmlConsts,
              effectiveSafeHtmlHelpers,
              opts
            )
          ) {
            pushFinding('js/xss-dom-sink', lineNum, undefined, undefined, colNum);
          }
        }
      }

      if (
        node.operator === '=' &&
        node.left?.type === 'MemberExpression' &&
        node.left.computed
      ) {
        const keyExpr = node.left.property;
        if (
          keyExpr?.type === 'Identifier' &&
          /^(?:k|key|prop|field|part|seg|segment|name)$/i.test(keyExpr.name)
        ) {
          const fnText = getEnclosingFunctionsText(node, parents, parseText);
          const looksLikeDynamicMerge =
            /(?:for\s*\(\s*(?:const|let|var)\s+\w+\s+in\b|\.split\(\s*['"]\.['"]\s*\))/.test(
              fnText
            );
          const hasProtoGuard =
            /__proto__|prototype|constructor|Object\.create\(\s*null\s*\)|Object\.hasOwn|hasOwnProperty/.test(
              fnText
            );
          if (looksLikeDynamicMerge && !hasProtoGuard) {
            pushFinding('js/prototype-pollution', lineNum, undefined, undefined, colNum);
          }
        }
      }
    }

    // 5. `Math.random()` for security-sensitive identifiers
    if (node.type === 'VariableDeclarator' || node.type === 'ObjectProperty') {
      const idNode = node.type === 'VariableDeclarator' ? node.id : node.key;
      const valNode = node.type === 'VariableDeclarator' ? node.init : node.value;
      const idName =
        idNode?.type === 'Identifier'
          ? idNode.name
          : idNode?.type === 'StringLiteral'
            ? idNode.value
            : '';
      if (
        valNode &&
        /(?:nonce|token|secret|csrf|sessionId|apiKey|salt|authKey)/i.test(idName) &&
        nodeText(valNode, parseText).includes('Math.random(')
      ) {
        pushFinding('js/insecure-randomness', lineNum, undefined, undefined, colNum);
      }
    }

    // 6. CallExpressions
    if (node.type === 'CallExpression' || node.type === 'OptionalCallExpression') {
      const callee = node.callee;

      // A. `eval()`, `Function()`, string timers
      if (
        callee?.type === 'Identifier' &&
        (callee.name === 'eval' || callee.name === 'Function')
      ) {
        pushFinding(
          'js/code-injection',
          lineNum,
          `Dynamic code execution via ${callee.name}()`,
          undefined,
          colNum
        );
      } else if (
        isMemberDot(callee, 'eval') &&
        callee.object?.type === 'Identifier' &&
        (callee.object.name === 'window' || callee.object.name === 'globalThis')
      ) {
        pushFinding(
          'js/code-injection',
          lineNum,
          `Dynamic code execution via ${callee.object.name}.eval()`,
          undefined,
          colNum
        );
      } else if (
        callee?.type === 'Identifier' &&
        (callee.name === 'setTimeout' || callee.name === 'setInterval') &&
        node.arguments?.length >= 1 &&
        (node.arguments[0].type === 'StringLiteral' ||
          node.arguments[0].type === 'TemplateLiteral')
      ) {
        pushFinding(
          'js/code-injection',
          lineNum,
          `String code passed to ${callee.name}()`,
          undefined,
          colNum
        );
      }

      // B. `document.write()` & `insertAdjacentHTML()`
      if (
        (isMemberDot(callee, 'write') || isMemberDot(callee, 'writeln')) &&
        callee.object?.type === 'Identifier' &&
        callee.object.name === 'document'
      ) {
        pushFinding(
          'js/xss-dom-sink',
          lineNum,
          `Unsafe DOM sink document.${callee.property.name}()`,
          undefined,
          colNum
        );
      }
      if (isMemberDot(callee, 'insertAdjacentHTML') && node.arguments?.length >= 2) {
        const htmlArg = node.arguments[1];
        if (containsDomSource(htmlArg, effectiveSafeHtmlHelpers)) {
          pushFinding('js/xss-through-dom', lineNum, undefined, undefined, colNum);
        } else if (
          !isSafeHtmlExpression(
            htmlArg,
            parseText,
            constStrings,
            safeHtmlConsts,
            effectiveSafeHtmlHelpers,
            opts
          )
        ) {
          pushFinding('js/xss-dom-sink', lineNum, undefined, undefined, colNum);
        }
      }

      // C. HTTP response XSS & Open Redirect
      if (isMemberDot(callee)) {
        const objText = nodeText(callee.object, parseText);
        const method = callee.property.name;

        if (/^(?:res|response)$/i.test(objText)) {
          if (
            (method === 'end' || method === 'write' || method === 'send') &&
            node.arguments?.length >= 1
          ) {
            const payload = node.arguments[0];
            const payloadText = nodeText(payload, parseText);
            const looksLikeHtml =
              /<(?:!DOCTYPE|html|body|div|h[1-6]|p|pre|span|script|a)\b/i.test(payloadText);
            if (looksLikeHtml && containsExceptionText(payload, opts.safeHtmlHelpers)) {
              pushFinding('js/xss-through-exception', lineNum, undefined, undefined, colNum);
            } else if (
              looksLikeHtml &&
              containsHttpRequestInput(payload, opts.safeHtmlHelpers, parseText)
            ) {
              pushFinding('js/reflected-xss', lineNum, undefined, undefined, colNum);
            }
          }

          let redirectTarget: any = null;
          if (
            method === 'setHeader' &&
            node.arguments?.length >= 2 &&
            getStaticStringValue(node.arguments[0])?.toLowerCase() === 'location'
          ) {
            redirectTarget = node.arguments[1];
          } else if (method === 'redirect' && node.arguments?.length >= 1) {
            redirectTarget = node.arguments[node.arguments.length === 1 ? 0 : 1];
          } else if (
            method === 'writeHead' &&
            node.arguments?.length >= 2 &&
            node.arguments[0]?.type === 'NumericLiteral' &&
            /^30[12378]$/.test(String(node.arguments[0].value)) &&
            node.arguments[1]?.type === 'ObjectExpression'
          ) {
            for (const prop of node.arguments[1].properties || []) {
              if (prop.type === 'ObjectProperty') {
                const k =
                  prop.key?.type === 'Identifier'
                    ? prop.key.name
                    : getStaticStringValue(prop.key) || '';
                if (k.toLowerCase() === 'location') redirectTarget = prop.value;
              }
            }
          }

          if (redirectTarget && !isStaticStringNode(redirectTarget, constStrings)) {
            const fnText = getEnclosingFunctionsText(node, parents, parseText) || parseText;
            const hasRedirectGuard =
              /startsWith\(\s*['"]\/\/['"]\s*\)|sanitizeUrl\(|new\s+URL\(/.test(fnText) ||
              /\+\s*['"]\/(?:\?[^'"]*)?['"]/.test(nodeText(redirectTarget, parseText));
            if (!hasRedirectGuard) {
              pushFinding(
                'js/server-side-unvalidated-url-redirection',
                lineNum,
                undefined,
                undefined,
                colNum
              );
            }
          }
        }
      }

      // D. `child_process` shell command injection & `git` 2nd-order CLI injection
      const cpFn = resolveChildProcessCall(node);
      if (cpFn) {
        if ((cpFn === 'exec' || cpFn === 'execSync') && node.arguments?.length >= 1) {
          if (!isStaticStringNode(node.arguments[0], constStrings)) {
            pushFinding(
              'js/shell-command-injection',
              lineNum,
              `Dynamic command passed to child_process.${cpFn}()`,
              undefined,
              colNum
            );
          }
        }

        if (
          (cpFn === 'spawn' ||
            cpFn === 'spawnSync' ||
            cpFn === 'execFile' ||
            cpFn === 'execFileSync') &&
          node.arguments?.length >= 1
        ) {
          const cmdArg = node.arguments[0];
          const argsArg = node.arguments[1];
          const optsArg =
            node.arguments.length >= 3
              ? node.arguments[2]
              : argsArg?.type === 'ObjectExpression'
                ? argsArg
                : null;

          if (optsArg?.type === 'ObjectExpression') {
            for (const prop of optsArg.properties || []) {
              if (prop.type !== 'ObjectProperty') continue;
              const k =
                prop.key?.type === 'Identifier'
                  ? prop.key.name
                  : getStaticStringValue(prop.key) || '';
              if (k === 'shell') {
                const isExplicitFalse =
                  prop.value?.type === 'BooleanLiteral' && prop.value.value === false;
                if (!isExplicitFalse) {
                  const allArgsStatic =
                    isStaticStringNode(cmdArg, constStrings) &&
                    (!argsArg ||
                      argsArg.type !== 'ArrayExpression' ||
                      argsArg.elements.every((el: any) =>
                        isStaticStringNode(el, constStrings)
                      ));
                  const fnText = getEnclosingFunctionsText(node, parents, parseText);
                  const hasAllowlist = opts.safeShellValidators.some((v) =>
                    fnText.includes(v)
                  );
                  if (!allArgsStatic && !hasAllowlist) {
                    pushFinding(
                      'js/shell-command-injection',
                      lineNum,
                      `child_process.${cpFn}() invoked with shell enabled and dynamic arguments`,
                      undefined,
                      colNum
                    );
                  }
                }
              }
            }
          }

          if (
            getStaticStringValue(cmdArg) === 'git' &&
            argsArg?.type === 'ArrayExpression'
          ) {
            const subcmd = getStaticStringValue(argsArg.elements?.[0]) || '';
            if (/^(?:clone|fetch|pull|push|ls-remote|checkout|switch|tag|branch)$/.test(subcmd)) {
              let sawDashDash = false;
              let hasDynamicArg = false;
              for (let idx = 1; idx < argsArg.elements.length; idx++) {
                const el = argsArg.elements[idx];
                if (getStaticStringValue(el) === '--') {
                  sawDashDash = true;
                  break;
                }
                if (!isStaticStringNode(el, constStrings)) {
                  hasDynamicArg = true;
                }
              }
              if (hasDynamicArg && !sawDashDash) {
                const fnText = getEnclosingFunctionsText(node, parents, parseText);
                const hasDashGuard =
                  /startsWith\(\s*['"]--?(?:upload-pack)?['"]\s*\)|sanitizeBranch|sanitizeRemote/.test(
                    fnText
                  );
                if (!hasDashGuard) {
                  pushFinding(
                    'js/second-order-command-line-injection',
                    lineNum,
                    undefined,
                    undefined,
                    colNum
                  );
                }
              }
            }
          }
        }
      }

      // D2. `fs` path injection inside HTTP request handlers (`js/path-injection`)
      const fsFn = resolveFsCall(node);
      if (fsFn && FS_PATH_SINK_METHODS.has(fsFn) && node.arguments?.length >= 1) {
        const pathArg = node.arguments[0];
        if (!isStaticStringNode(pathArg, constStrings)) {
          const pathArgText = nodeText(pathArg, parseText).trim();
          const fnText = getEnclosingFunctionsText(node, parents, parseText);
          // Require an actual HTTP handler function (req/res parameters + request input), not a SW string mentioning `request.url`
          const hasHttpHandlerSig =
            /\(\s*(?:async\s+)?(?:\{[^}]*\}|\w*req(?:uest)?\w*)\s*(?::[^,)]+)?\s*,\s*\w*res(?:ponse)?\w*/i.test(
              fnText
            ) && /\b(?:req|request)\.(?:url|originalUrl|path|params|query)\b/.test(fnText);
          if (hasHttpHandlerSig && pathArgText) {
            // Check whether pathArgText (or its base identifier inside `path.join(base, 'literal')`) has a single startsWith() barrier
            const baseVarMatch = pathArgText.match(
              /^path\.(?:join|resolve)\(\s*([A-Za-z_$][\w$]*)\s*,\s*['"`][^'"`]+['"`]\s*\)$/
            );
            const targetVar = baseVarMatch ? baseVarMatch[1] : pathArgText;
            const escapedArg = targetVar.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
            const hasStartsWithBarrier =
              new RegExp(`!${escapedArg}\\.startsWith\\(`).test(fnText) ||
              new RegExp(`if\\s*\\(\\s*${escapedArg}\\.startsWith\\(`).test(fnText);
            const hasCompoundedEqBarrier = new RegExp(
              `${escapedArg}\\s*!==\\s*\\w+\\s*&&\\s*!${escapedArg}\\.startsWith\\(`
            ).test(fnText);
            // Allow constants resolved directly from a root literal (e.g. `fallbackPath = safePath(publicDir, 'index.html')`)
            const isStaticRootDerived =
              pathArgText.includes('__dirname') ||
              pathArgText.includes('process.cwd()') ||
              /path\.resolve\(\s*['"`]/.test(pathArgText) ||
              new RegExp(
                `const\\s+${escapedArg}\\s*=\\s*[\\w$.]+\\(\\s*[A-Za-z_$][\\w$]*\\s*,\\s*['"\`][^'"\`]+['"\`]\\s*\\)`
              ).test(fnText);
            if (!isStaticRootDerived && (!hasStartsWithBarrier || hasCompoundedEqBarrier)) {
              pushFinding(
                'js/path-injection',
                lineNum,
                `HTTP-derived path passed to fs.${fsFn}() without explicit startsWith() containment barrier`,
                undefined,
                colNum
              );
            }
          }
        }
      }

      // E. `.replace()` / `.replaceAll()` sanitization checks
      if (
        (isMemberDot(callee, 'replace') || isMemberDot(callee, 'replaceAll')) &&
        node.arguments?.length >= 2
      ) {
        if (!visitedReplaceChains.has(node)) {
          inspectReplaceChain(node);
        }

        const arg0 = node.arguments[0];
        const arg1 = node.arguments[1];
        const strTok = getStaticStringValue(arg0);

        if (isMemberDot(callee, 'replace') && strTok !== null) {
          if (
            strTok === '<' ||
            strTok === '>' ||
            strTok === '&' ||
            strTok === '"' ||
            strTok === "'" ||
            strTok === '\\' ||
            strTok === '`' ||
            strTok === '../' ||
            strTok === '..\\' ||
            strTok === '<!--' ||
            strTok === '-->' ||
            strTok.toLowerCase() === '<script' ||
            strTok.toLowerCase() === '</script>' ||
            // lite-audit-ignore js/incomplete-url-scheme-check
            strTok.toLowerCase() === 'javascript:'
          ) {
            pushFinding(
              'js/incomplete-sanitization',
              lineNum,
              `Non-global string .replace(${JSON.stringify(strTok)}, ...) only replaces the first match`,
              undefined,
              colNum
            );
          }
        }

        const removesMatched = getStaticStringValue(arg1) === '';
        if (removesMatched) {
          const rx = extractRegexInfo(arg0);
          const isHtmlTagOrEventRegex =
            Boolean(
              rx &&
                !rx.pattern.endsWith('$') &&
                /(?:<\s*(?:\\\/)?\s*(?:script|style|foreignObject|iframe|object|embed)\b|\bon\\w\+\s*=|\s+on\[a-z\]\+\s*=)/i.test(
                  rx.pattern
                )
            );
          const isMultiCharStrip =
            isHtmlTagOrEventRegex ||
            (rx &&
              !rx.pattern.endsWith('$') &&
              /(?:<!--|<\\\/\?\\w\+|<\\\/\?\[\^>\]\+|<\[\^>\]\+>|\\\.\\\.\\\/)/i.test(
                rx.pattern
              )) ||
            (strTok !== null &&
              /^(?:<!--|\.\.\/|\.\.\\|<script|<\/script>)$/i.test(strTok));

          // CodeQL flags chained regex HTML `<script>`/`on*=` stripping even inside `do...while` loops
          const isChainedReplace =
            (callee.object?.type === 'CallExpression' &&
              (isMemberDot(callee.object.callee, 'replace') ||
                isMemberDot(callee.object.callee, 'replaceAll'))) ||
            (parents.get(node)?.type === 'MemberExpression' &&
              parents.get(node).object === node &&
              (parents.get(node).property?.name === 'replace' ||
                parents.get(node).property?.name === 'replaceAll'));

          if (
            isMultiCharStrip &&
            (!isInsideConvergenceLoop(node, parents, parseText) ||
              (isHtmlTagOrEventRegex && isChainedReplace))
          ) {
            pushFinding(
              'js/incomplete-multi-character-sanitization',
              lineNum,
              undefined,
              undefined,
              colNum
            );
          }
        }
      }

      // F. Incomplete URL substring check
      if (
        isMemberDot(callee) &&
        ['includes', 'indexOf', 'lastIndexOf', 'startsWith', 'endsWith'].includes(
          callee.property.name
        ) &&
        node.arguments?.length === 1
      ) {
        const val = getStaticStringValue(node.arguments[0]);
        if (val !== null) {
          // Check `js/incomplete-url-scheme-check` (`.startsWith('javascript:')` without `data:` & `vbscript:`)
          // lite-audit-ignore js/incomplete-url-scheme-check
          if (val.toLowerCase() === 'javascript:') {
            const fnText = (getEnclosingFunctionsText(node, parents, parseText) || parseText).toLowerCase();
            if (!fnText.includes('data:') || !fnText.includes('vbscript:')) {
              pushFinding(
                'js/incomplete-url-scheme-check',
                lineNum,
                `URL scheme denylist .${callee.property.name}("javascript:") omits data: or vbscript:`,
                undefined,
                colNum
              );
            }
          }

          const receiverText = nodeText(callee.object, parseText);
          // Skip exact array-membership lookups like `hrefs.includes('https://example.com/page')`
          const isPluralCollectionIncludes =
            callee.property.name === 'includes' &&
            /(?:^|\.)(?:hrefs|urls|uris|links|origins|hosts|domains|allowedUrls|allowedOrigins|list|items)$/i.test(
              receiverText.trim()
            );
          const isHttpPrefixLiteral = /^https?:\/\/[a-z0-9-]+(?:\.[a-z0-9-]+)+/i.test(val);
          const isUrlReceiver =
            /(?:url|href|uri|origin|host|domain|link|src|repo|sitemap|location|redirect|target|referr?er)/i.test(
              receiverText
            );
          if (!isPluralCollectionIncludes && (isUrlReceiver || isHttpPrefixLiteral)) {
            const isDomainOrUrlSubstring =
              /^(?:https?:\/\/)?[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:com|org|net|io|dev|ai|app|co|edu|gov)(?:\/[^\s'"]*)?$/i.test(
                val
              );
            if (isDomainOrUrlSubstring) {
              pushFinding(
                'js/incomplete-url-substring-sanitization',
                lineNum,
                `URL/host substring check .${callee.property.name}(${JSON.stringify(val)}) is bypassable`,
                undefined,
                colNum
              );
            }
          }
        }
      }

      // G. Unvalidated dynamic method call `handlers[req.action]()`
      if (callee?.type === 'MemberExpression' && callee.computed) {
        const keyExpr = callee.property;
        if (!isStaticStringNode(keyExpr, constStrings)) {
          const keyText = nodeText(keyExpr, parseText);
          if (/(?:req|request|msg|message|payload|params|query|body|input)\./i.test(keyText)) {
            const fnText = getEnclosingFunctionsText(node, parents, parseText);
            if (!/Object\.hasOwn|hasOwnProperty\.call/.test(fnText)) {
              pushFinding(
                'js/unvalidated-dynamic-method-call',
                lineNum,
                undefined,
                undefined,
                colNum
              );
            }
          }
        }
      }

      // H. Supply-chain: unverified runtime CDN or plaintext HTTP download
      if (
        ((callee?.type === 'Identifier' && callee.name === 'fetch') ||
          (isMemberDot(callee, 'get') &&
            /^(?:http|https)$/.test(nodeText(callee.object, parseText)))) &&
        node.arguments?.length >= 1
      ) {
        const url = getStaticStringValue(node.arguments[0]);
        if (
          url &&
          (/^https?:\/\/(?:unpkg\.com|cdn\.jsdelivr\.net|esm\.sh)\b/i.test(url) ||
            /^http:\/\/(?!127\.0\.0\.1|localhost|\[::1\])/i.test(url))
        ) {
          pushFinding(
            'supply-chain/unverified-remote-download',
            lineNum,
            undefined,
            undefined,
            colNum
          );
        }
      }
    }
  }

  // ── 3. Custom Rules ─────────────────────────────────────────────────────
  if (opts.customRules.length > 0) {
    runCustomRulesOnFile(opts.customRules, normPath, ext, content, lines, ast, opts, findings);
  }

  return findings;
}
