/**
 * lite-audit : Unified Diff Parser, In-Memory Patch Applier & Git/PR Integration
 */

import { execFileSync } from 'node:child_process';
import type { DiffHunk, FileDiff } from './types.js';

/**
 * Parse a standard unified git/GitHub diff (`git diff` / `gh pr diff`) into
 * per-file hunks and exact 1-based added/modified target line numbers.
 */
export function parseUnifiedDiff(diffText: string): Map<string, FileDiff> {
  const files = new Map<string, FileDiff>();
  if (!diffText || !diffText.trim()) return files;

  const lines = diffText.split('\n');
  let currentFile: FileDiff | null = null;
  let currentHunk: DiffHunk | null = null;
  let newLineNum = 0;

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];

    if (line.startsWith('diff --git ')) {
      currentFile = null;
      currentHunk = null;
      continue;
    }

    if (line.startsWith('+++ ')) {
      const target = line.slice(4).trim();
      if (target === '/dev/null') {
        currentFile = null;
        continue;
      }
      const relPath = target.startsWith('b/') ? target.slice(2) : target;
      let existing = files.get(relPath);
      if (!existing) {
        existing = {
          relPath,
          hunks: [],
          addedLines: new Set<number>(),
          addedSourceLines: [],
        };
        files.set(relPath, existing);
      }
      currentFile = existing;
      currentHunk = null;
      continue;
    }

    if (!currentFile) continue;

    const hunkMatch = line.match(/^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@/);
    if (hunkMatch) {
      const oldStart = parseInt(hunkMatch[1], 10);
      const oldCount = hunkMatch[2] !== undefined ? parseInt(hunkMatch[2], 10) : 1;
      const newStart = parseInt(hunkMatch[3], 10);
      const newCount = hunkMatch[4] !== undefined ? parseInt(hunkMatch[4], 10) : 1;
      newLineNum = newStart;
      currentHunk = { oldStart, oldCount, newStart, newCount, lines: [] };
      currentFile.hunks.push(currentHunk);
      continue;
    }

    if (currentHunk) {
      if (line.startsWith('+') && !line.startsWith('+++')) {
        const text = line.slice(1);
        currentHunk.lines.push({ type: '+', text });
        if (currentFile.addedLines instanceof Set) {
          currentFile.addedLines.add(newLineNum);
        }
        currentFile.addedSourceLines.push({ lineNumber: newLineNum, text });
        newLineNum++;
      } else if (line.startsWith('-') && !line.startsWith('---')) {
        currentHunk.lines.push({ type: '-', text: line.slice(1) });
      } else if (line.startsWith(' ')) {
        currentHunk.lines.push({ type: ' ', text: line.slice(1) });
        newLineNum++;
      }
    }
  }

  return files;
}

function buildLineAlignedSnippet(fileDiff: FileDiff): string {
  const maxLine = fileDiff.addedSourceLines.reduce((m, l) => Math.max(m, l.lineNumber), 0);
  const arr = new Array<string>(maxLine).fill('');
  for (const item of fileDiff.addedSourceLines) {
    arr[item.lineNumber - 1] = item.text;
  }
  return arr.join('\n');
}

/**
 * Reconstruct post-patch file contents in memory so AST rules (imports,
 * enclosing `do...while` loops, variable declarations) run with full context
 * without checking out untrusted PR branches on disk.
 */
export function applyUnifiedDiffToContent(
  baseContent: string,
  fileDiff: FileDiff
): { content: string; exact: boolean } {
  if (!baseContent) {
    return { content: buildLineAlignedSnippet(fileDiff), exact: true };
  }

  const baseLines = baseContent.split('\n');
  const out: string[] = [];
  let baseIdx = 0;

  for (const hunk of fileDiff.hunks) {
    const targetOldIdx = Math.max(0, hunk.oldStart - 1);
    while (baseIdx < targetOldIdx && baseIdx < baseLines.length) {
      out.push(baseLines[baseIdx++]);
    }

    for (const hl of hunk.lines) {
      if (hl.type === ' ') {
        if (baseLines[baseIdx] !== hl.text) {
          return { content: buildLineAlignedSnippet(fileDiff), exact: false };
        }
        out.push(baseLines[baseIdx++]);
      } else if (hl.type === '-') {
        if (baseLines[baseIdx] !== hl.text) {
          return { content: buildLineAlignedSnippet(fileDiff), exact: false };
        }
        baseIdx++;
      } else if (hl.type === '+') {
        out.push(hl.text);
      }
    }
  }

  while (baseIdx < baseLines.length) {
    out.push(baseLines[baseIdx++]);
  }

  return { content: out.join('\n'), exact: true };
}

export function tryGitOutput(cwd: string, gitArgs: string[]): string {
  try {
    return execFileSync('git', gitArgs, {
      cwd,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
      maxBuffer: 32 * 1024 * 1024,
    });
  } catch {
    return '';
  }
}

export function collectLocalCommitAndWorkingDiff(cwd: string): Map<string, FileDiff> {
  const combined = new Map<string, FileDiff>();

  const mergeDiff = (diffText: string) => {
    const parsed = parseUnifiedDiff(diffText);
    for (const [relPath, info] of parsed.entries()) {
      const existing = combined.get(relPath);
      if (!existing) {
        combined.set(relPath, info);
      } else if (existing.addedLines instanceof Set && info.addedLines instanceof Set) {
        for (const ln of info.addedLines) existing.addedLines.add(ln);
      }
    }
  };

  const upstreamDiff = tryGitOutput(cwd, ['diff', '-U0', '@{u}...HEAD']);
  if (upstreamDiff) mergeDiff(upstreamDiff);

  const headDiff = tryGitOutput(cwd, ['diff', '-U0', 'HEAD']);
  if (headDiff) mergeDiff(headDiff);

  const untracked = tryGitOutput(cwd, ['ls-files', '--others', '--exclude-standard']);
  if (untracked) {
    for (const rel of untracked.split('\n').map((s) => s.trim()).filter(Boolean)) {
      combined.set(rel, {
        relPath: rel,
        hunks: [],
        addedLines: 'all',
        addedSourceLines: [],
      });
    }
  }

  return combined;
}

export function fetchGitHubPrDiff(
  prNumber: number | string,
  opts: { cwd?: string; repo?: string } = {}
): string {
  const cleanPr = String(prNumber).trim();
  if (!/^\d+$/.test(cleanPr)) {
    throw new Error(`Invalid PR number "${prNumber}". Expected a positive integer.`);
  }
  const ghArgs = ['pr', 'diff', cleanPr];
  if (opts.repo) {
    if (!/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(opts.repo)) {
      throw new Error(`Invalid GitHub repository slug "${opts.repo}". Expected "owner/repo".`);
    }
    ghArgs.push('-R', opts.repo);
  }
  return execFileSync('gh', ghArgs, {
    cwd: opts.cwd || process.cwd(),
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
    maxBuffer: 32 * 1024 * 1024,
  });
}
