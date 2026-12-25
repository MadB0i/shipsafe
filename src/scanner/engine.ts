import * as crypto from 'node:crypto';
import * as path from 'node:path';
import { buildFixPrompt, redactSecrets } from '../prompts/fixPromptBuilder';
import { ALL_RULES } from '../rules';
import type {
  Finding,
  Rule,
  RuleMatch,
  ScanOptions,
  ScanResult,
  ScoreBreakdown,
  Severity,
  WalkedFile,
  WorkspaceContext,
} from '../types';
import { readSingleFile, walkWorkspace, type WalkOptions } from './fileWalker';
import { extractNotebookVirtualBlocks } from './notebook';
import { applyInlineSuppressions } from './suppression';

const MAX_SNIPPET_LENGTH = 240;

/** Penalty points subtracted from 100 per finding severity. */
export const SEVERITY_PENALTIES: Readonly<Record<Severity, number>> = {
  critical: 20,
  high: 10,
  medium: 4,
  info: 0,
};

const SEVERITY_ORDER: Readonly<Record<Severity, number>> = {
  critical: 0,
  high: 1,
  medium: 2,
  info: 3,
};

/** Build a collision-free deterministic Finding ID safe across multi-root workspaces. */
export function buildFindingId(
  ruleId: string,
  filePath: string,
  relativePath: string,
  line: number,
  column: number
): string {
  const norm = process.platform === 'win32' ? filePath.toLowerCase() : filePath;
  const hash = crypto.createHash('sha256').update(norm).digest('hex').slice(0, 8);
  return `${ruleId}:${relativePath}#${hash}:${line}:${column}`;
}

/**
 * Calculate the 0–100 Launch Readiness Score from a list of findings.
 * Starts at 100 and subtracts 20 per critical, 10 per high, 4 per medium, and
 * 0 per info finding, floored at 0.
 */
export function calculateScore(findings: readonly Finding[]): ScoreBreakdown {
  let criticalCount = 0;
  let highCount = 0;
  let mediumCount = 0;
  let infoCount = 0;

  for (const finding of findings) {
    switch (finding.severity) {
      case 'critical':
        criticalCount++;
        break;
      case 'high':
        highCount++;
        break;
      case 'medium':
        mediumCount++;
        break;
      case 'info':
        infoCount++;
        break;
    }
  }

  const penaltyPoints =
    criticalCount * SEVERITY_PENALTIES.critical +
    highCount * SEVERITY_PENALTIES.high +
    mediumCount * SEVERITY_PENALTIES.medium;

  return {
    score: Math.max(0, 100 - penaltyPoints),
    criticalCount,
    highCount,
    mediumCount,
    ...(infoCount > 0 ? { infoCount } : {}),
    totalFindings: findings.length,
    penaltyPoints,
  };
}

/**
 * Remove duplicate findings sharing the same rule ID, path, line, and column.
 */
export function deduplicateFindings(findings: readonly Finding[]): Finding[] {
  const seen = new Set<string>();
  const unique: Finding[] = [];

  for (const finding of findings) {
    const rawPathKey = finding.filePath || finding.relativePath;
    const pathKey = process.platform === 'win32' ? rawPathKey.toLowerCase() : rawPathKey;
    const key = `${finding.ruleId}\0${pathKey}\0${finding.line}\0${finding.column}`;
    if (seen.has(key)) {
      continue;
    }
    seen.add(key);
    unique.push(finding);
  }

  return unique;
}

/**
 * Sort findings deterministically by severity (critical -> high -> medium),
 * then relative file path, line number, column number, rule ID, and absolute file path.
 */
export function sortFindings(findings: readonly Finding[]): Finding[] {
  return [...findings].sort((a, b) => {
    const sevDiff = SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity];
    if (sevDiff !== 0) {
      return sevDiff;
    }

    if (a.relativePath !== b.relativePath) {
      return a.relativePath < b.relativePath ? -1 : 1;
    }

    if (a.line !== b.line) {
      return a.line - b.line;
    }

    if (a.column !== b.column) {
      return a.column - b.column;
    }

    if (a.ruleId !== b.ruleId) {
      return a.ruleId < b.ruleId ? -1 : 1;
    }

    if (a.filePath !== b.filePath) {
      return a.filePath < b.filePath ? -1 : 1;
    }

    return 0;
  });
}

function buildSafeSnippet(
  rawSource: string,
  explicitSecrets?: readonly string[],
  column = 1
): string {
  // Always redact BEFORE truncating so secrets split at the boundary are never partially leaked
  const redacted = redactSecrets(rawSource, explicitSecrets).replace(/\r?\n/g, ' ').trim();
  if (redacted.length <= MAX_SNIPPET_LENGTH) {
    return redacted;
  }

  if (column > 160) {
    const searchLimit = Math.min(column + 10, redacted.length);
    const markerIdx = redacted.lastIndexOf('***REDACTED***', searchLimit);
    const anchor =
      markerIdx !== -1 ? Math.min(column - 1, markerIdx) : Math.min(column - 1, redacted.length);

    if (anchor + 80 >= redacted.length) {
      const keepTail = MAX_SNIPPET_LENGTH - 3;
      const start = Math.max(0, redacted.length - keepTail);
      return start > 0 ? `...${redacted.slice(start)}` : redacted.slice(0, MAX_SNIPPET_LENGTH);
    }

    const keepMid = MAX_SNIPPET_LENGTH - 6;
    const start = Math.max(0, Math.min(anchor - 60, redacted.length - keepMid));
    const slice = redacted.slice(start, start + keepMid);
    return start > 0 ? `...${slice}...` : `${slice}...`;
  }

  return `${redacted.slice(0, MAX_SNIPPET_LENGTH - 3)}...`;
}

function evaluateRuleWithNotebookChunks(
  rule: Rule,
  file: WalkedFile,
  workspace: WorkspaceContext,
  notebookBlocks: ReturnType<typeof extractNotebookVirtualBlocks>
): RuleMatch[] {
  const directMatches = rule.evaluate({ file, workspace });
  if (rule.category !== 'secrets' || notebookBlocks.length === 0) {
    return directMatches;
  }

  const seenSecrets = new Set<string>();
  for (const m of directMatches) {
    if (m.secretMatches) {
      for (const s of m.secretMatches) {
        seenSecrets.add(s);
      }
    }
  }

  const combined = [...directMatches];
  for (const block of notebookBlocks) {
    const virtualFile: WalkedFile = {
      ...file,
      content: block.text,
      lines: block.text.split(/\r?\n/),
    };
    const virtualMatches = rule.evaluate({ file: virtualFile, workspace });
    for (const vm of virtualMatches) {
      const secrets = vm.secretMatches ?? [];
      if (secrets.length > 0 && secrets.every((s) => seenSecrets.has(s))) {
        continue;
      }
      for (const s of secrets) {
        seenSecrets.add(s);
      }
      const mappedLine = Math.max(
        1,
        Math.min(file.lines.length, block.startLine + vm.line - 1)
      );
      const vLineText = virtualFile.lines[vm.line - 1] ?? block.text;
      combined.push({
        ...vm,
        line: mappedLine,
        endLine: mappedLine,
        column: 1,
        endColumn: Math.max(1, (file.lines[mappedLine - 1]?.length ?? 0) + 1),
        snippet: vm.snippet ?? vLineText,
      });
    }
  }

  return combined;
}

function evaluateRulesOnFile(
  file: WalkedFile,
  workspace: WorkspaceContext,
  rules: readonly Rule[]
): { findings: Finding[]; ignoredCount: number } {
  const findings: Finding[] = [];
  let ignoredCount = 0;
  const totalLines = Math.max(1, file.lines.length);
  const notebookBlocks =
    file.extension === '.ipynb' ? extractNotebookVirtualBlocks(file) : [];

  for (const rule of rules) {
    const rawMatches = evaluateRuleWithNotebookChunks(
      rule,
      file,
      workspace,
      notebookBlocks
    );
    const { active, ignoredCount: ruleIgnored } = applyInlineSuppressions(
      file.lines,
      rule.id,
      rawMatches
    );
    ignoredCount += ruleIgnored;

    for (const match of active) {
      const line = Math.max(1, Math.min(Math.floor(match.line), totalLines));
      const column = Math.max(1, Math.floor(match.column ?? 1));
      const endLine = Math.max(
        line,
        Math.min(Math.floor(match.endLine ?? line), totalLines)
      );
      const rawLineText = file.lines[line - 1] ?? '';
      const endColumn =
        match.endColumn !== undefined
          ? Math.max(1, Math.floor(match.endColumn))
          : Math.max(column, rawLineText.length + 1);

      const rawSnippetSource = match.snippet ?? rawLineText;
      const safeSnippet = buildSafeSnippet(rawSnippetSource, match.secretMatches, column);

      const effectiveSeverity = match.severity ?? rule.severity;
      const effectiveTitle =
        match.title && match.title.trim().length > 0
          ? redactSecrets(match.title.trim(), match.secretMatches)
          : rule.title;

      const effectiveExplanation =
        match.explanation && match.explanation.trim().length > 0
          ? redactSecrets(match.explanation.trim(), match.secretMatches)
          : rule.explanation;

      const effectiveFixTemplate =
        match.fixPromptTemplate && match.fixPromptTemplate.trim().length > 0
          ? redactSecrets(match.fixPromptTemplate.trim(), match.secretMatches)
          : undefined;

      const message =
        match.message && match.message.trim().length > 0
          ? redactSecrets(match.message.trim(), match.secretMatches)
          : effectiveExplanation;

      const effectiveRule: Rule =
        effectiveSeverity === rule.severity && effectiveTitle === rule.title
          ? rule
          : { ...rule, severity: effectiveSeverity, title: effectiveTitle };

      const fixPrompt = buildFixPrompt({
        rule: effectiveRule,
        relativePath: file.relativePath,
        line,
        snippet: safeSnippet,
        explicitSecrets: match.secretMatches,
        extraContext: match.extraContext,
        explanationOverride: effectiveExplanation,
        fixPromptTemplateOverride: effectiveFixTemplate,
      });

      findings.push({
        id: buildFindingId(rule.id, file.absolutePath, file.relativePath, line, column),
        ruleId: rule.id,
        title: effectiveTitle,
        severity: effectiveSeverity,
        category: rule.category,
        tier: rule.tier,
        filePath: file.absolutePath,
        relativePath: file.relativePath,
        line,
        column,
        endLine,
        endColumn,
        snippet: safeSnippet,
        message,
        explanation: effectiveExplanation,
        ...(effectiveFixTemplate ? { remediation: effectiveFixTemplate } : {}),
        fixPrompt,
      });
    }
  }

  return { findings, ignoredCount };
}

function isRuleArray(value: readonly Rule[] | ScanOptions): value is readonly Rule[] {
  return Array.isArray(value);
}

function resolveScanArgs(rulesOrOptions?: readonly Rule[] | ScanOptions): {
  rules: readonly Rule[];
  walkOptions: WalkOptions;
} {
  if (!rulesOrOptions) {
    return { rules: ALL_RULES, walkOptions: {} };
  }
  if (isRuleArray(rulesOrOptions)) {
    return { rules: rulesOrOptions, walkOptions: {} };
  }
  return {
    rules: rulesOrOptions.rules ?? ALL_RULES,
    walkOptions: {
      maxFileSizeBytes: rulesOrOptions.maxFileSizeBytes,
      extraIgnoreDirs: rulesOrOptions.extraIgnoreDirs,
      extraIgnoreGlobs: rulesOrOptions.extraIgnoreGlobs,
    },
  };
}

/**
 * Scan an entire local workspace directory against all active ShipSafe rules.
 */
export async function scanWorkspace(
  workspaceRoot: string,
  rulesOrOptions?: readonly Rule[] | ScanOptions
): Promise<ScanResult> {
  const startedAt = Date.now();
  const { rules, walkOptions } = resolveScanArgs(rulesOrOptions);
  const { files, workspace, filesSkipped, skipReasons } = await walkWorkspace(
    workspaceRoot,
    walkOptions
  );

  const rawFindings: Finding[] = [];
  let ignoredCount = 0;
  for (const file of files) {
    const evaluated = evaluateRulesOnFile(file, workspace, rules);
    rawFindings.push(...evaluated.findings);
    ignoredCount += evaluated.ignoredCount;
  }

  const findings = sortFindings(deduplicateFindings(rawFindings));
  const score = calculateScore(findings);

  return {
    workspaceRoot: workspace.rootPath,
    mode: 'workspace',
    scannedAt: new Date().toISOString(),
    durationMs: Date.now() - startedAt,
    filesScanned: files.length,
    filesSkipped,
    skipReasons,
    ...(ignoredCount > 0 ? { ignoredCount } : {}),
    ruleCount: rules.length,
    findings,
    score,
  };
}

/**
 * Scan a single file (e.g., on save or via the "Scan Current File" command).
 */
export async function scanFile(
  filePath: string,
  workspaceRoot?: string,
  rulesOrOptions?: readonly Rule[] | ScanOptions
): Promise<ScanResult> {
  const startedAt = Date.now();
  const { rules, walkOptions } = resolveScanArgs(rulesOrOptions);
  const { file, workspace, skippedReason } = await readSingleFile(
    filePath,
    workspaceRoot,
    walkOptions
  );

  if (!file) {
    const resolvedFile = path.resolve(filePath);
    const rawRel = path.relative(workspace.rootPath, resolvedFile);
    const targetFile =
      rawRel && !rawRel.startsWith('..') && !path.isAbsolute(rawRel)
        ? rawRel.split(path.sep).join('/')
        : path.basename(resolvedFile);

    return {
      workspaceRoot: workspace.rootPath,
      mode: 'file',
      targetFile,
      scannedAt: new Date().toISOString(),
      durationMs: Date.now() - startedAt,
      filesScanned: 0,
      filesSkipped: 1,
      ...(skippedReason ? { skipReasons: { [skippedReason]: 1 } } : {}),
      ruleCount: rules.length,
      findings: [],
      score: calculateScore([]),
    };
  }

  const evaluated = evaluateRulesOnFile(file, workspace, rules);
  const findings = sortFindings(deduplicateFindings(evaluated.findings));
  const score = calculateScore(findings);

  return {
    workspaceRoot: workspace.rootPath,
    mode: 'file',
    targetFile: file.relativePath,
    scannedAt: new Date().toISOString(),
    durationMs: Date.now() - startedAt,
    filesScanned: 1,
    filesSkipped: 0,
    skipReasons: {},
    ...(evaluated.ignoredCount > 0 ? { ignoredCount: evaluated.ignoredCount } : {}),
    ruleCount: rules.length,
    findings,
    score,
  };
}
