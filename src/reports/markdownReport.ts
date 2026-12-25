import * as path from 'node:path';
import {
  chooseFence,
  formatInlineCode,
  redactSecrets,
  resolveFindingRemediation,
  resolveFindingRootCause,
  sortFindingsByPriority,
} from '../prompts/fixPromptBuilder';
import {
  formatIncompleteCoverageText,
  formatUnassessedCoverageText,
  getScoreVerdict,
} from '../scanner/coverage';
import type { ScanResult } from '../types';

const REPORT_FOOTER = 'Generated locally by ShipSafe — Zero code left your machine.';

function collapseSingleLine(value: string): string {
  return value.replace(/\r?\n/g, ' ').trim();
}

function escapeAngleBracketsOutsideBackticks(value: string): string {
  let result = '';
  let index = 0;

  while (index < value.length) {
    const tickStart = value.indexOf('`', index);
    if (tickStart === -1) {
      result += value.slice(index).replace(/</g, '&lt;').replace(/>/g, '&gt;');
      break;
    }

    result += value
      .slice(index, tickStart)
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;');

    const tickEnd = value.indexOf('`', tickStart + 1);
    if (tickEnd === -1) {
      result += value.slice(tickStart).replace(/</g, '&lt;').replace(/>/g, '&gt;');
      break;
    }

    result += value.slice(tickStart, tickEnd + 1);
    index = tickEnd + 1;
  }

  return result;
}

function escapeMarkdownProse(value: string): string {
  return escapeAngleBracketsOutsideBackticks(collapseSingleLine(value));
}

function escapeMarkdownBoldText(value: string): string {
  return collapseSingleLine(value)
    .replace(/\\/g, '\\\\')
    .replace(/([*_[\]`])/g, '\\$1')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');
}

function escapeTableCell(value: string): string {
  return collapseSingleLine(value)
    .replace(/\|/g, '\\|')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');
}

/**
 * Build a client-ready, secret-redacted Markdown security report (`SHIPSAFE-REPORT.md`)
 * for a ShipSafe scan result.
 */
export function buildMarkdownReport(scanResult: ScanResult): string {
  const workspaceLabel = scanResult.workspaceRoot
    ? path.basename(scanResult.workspaceRoot) || scanResult.workspaceRoot
    : 'Workspace';
  const { score, findings } = scanResult;
  const safeWorkspaceCell = formatInlineCode(escapeTableCell(workspaceLabel));
  const safeTimestampCell = formatInlineCode(
    escapeTableCell(scanResult.scannedAt || 'N/A')
  );
  const safeDurationMs = Number.isFinite(scanResult.durationMs)
    ? Math.max(0, Math.round(scanResult.durationMs))
    : 0;
  const safeFilesScanned = Number.isFinite(scanResult.filesScanned)
    ? Math.max(0, Math.floor(scanResult.filesScanned))
    : 0;
  const safeFilesSkipped = Number.isFinite(scanResult.filesSkipped)
    ? Math.max(0, Math.floor(scanResult.filesSkipped))
    : 0;
  const verdict = getScoreVerdict(score.score, safeFilesScanned);
  const isUnassessed = safeFilesScanned <= 0 && findings.length === 0;
  const incompleteCoverage = formatIncompleteCoverageText(scanResult.skipReasons);
  const unassessedCoverage = formatUnassessedCoverageText(
    safeFilesSkipped,
    scanResult.skipReasons
  );

  const headerLine = isUnassessed
    ? `**Workspace**: ${safeWorkspaceCell} | **Launch Readiness**: **${verdict.label}** | **Coverage**: ${escapeMarkdownProse(unassessedCoverage)}`
    : `**Workspace**: ${safeWorkspaceCell} | **Launch Readiness Score**: **${score.score}/100** | **Verdict**: **${verdict.label}**${incompleteCoverage ? ` | **Coverage**: Incomplete (${escapeMarkdownProse(incompleteCoverage)})` : ''}`;

  const lines: string[] = [
    '# ShipSafe Security Report',
    '',
    headerLine,
    '',
    '## Summary',
    '',
    '| Metric | Value |',
    '| --- | --- |',
    `| Workspace | ${safeWorkspaceCell} |`,
    `| Launch Readiness Score | ${isUnassessed ? 'Not Assessed' : `**${score.score}/100**`} |`,
    `| Verdict | **${verdict.label}** |`,
    `| Total Findings | ${score.totalFindings} |`,
    `| Critical Findings | ${score.criticalCount} |`,
    `| High Findings | ${score.highCount} |`,
    `| Medium Findings | ${score.mediumCount} |`,
    ...(score.infoCount ? [`| Informational Findings | ${score.infoCount} |`] : []),
    `| Files Scanned | ${safeFilesScanned} |`,
    ...(scanResult.ignoredCount
      ? [`| Suppressed (Inline Ignore) | ${scanResult.ignoredCount} |`]
      : []),
    ...(isUnassessed
      ? [`| Coverage | ${escapeTableCell(unassessedCoverage)} |`]
      : incompleteCoverage
        ? [`| Coverage | Incomplete (${escapeTableCell(incompleteCoverage)}) |`]
        : []),
    `| Scan Duration | ${safeDurationMs} ms |`,
    `| Scanned At | ${safeTimestampCell} |`,
    '',
    '## Findings Remediation Checklist',
    '',
  ];

  if (findings.length === 0) {
    if (isUnassessed) {
      lines.push(
        `Workspace was **${verdict.label}** (${escapeMarkdownProse(unassessedCoverage)}).`,
        ''
      );
    } else if (incompleteCoverage) {
      lines.push(
        `All clear across scanned files — 0 security issues detected (incomplete coverage: ${escapeMarkdownProse(incompleteCoverage)}).`,
        ''
      );
    } else {
      lines.push('All clear — 0 security issues detected.', '');
    }
  } else {
    const orderedFindings = sortFindingsByPriority(findings);

    for (const finding of orderedFindings) {
      const safeLine = Math.max(1, Math.floor(finding.line));
      const safeRuleId = formatInlineCode(finding.ruleId);
      const safeTitle = escapeMarkdownBoldText(finding.title);
      const safeLocation = formatInlineCode(`${finding.relativePath}:${safeLine}`);
      const safeSnippet = redactSecrets(finding.snippet.trim());
      const fence = chooseFence(safeSnippet);
      const snippetBody = safeSnippet || '(line content unavailable)';
      const indentedSnippet = snippetBody
        .split(/\r?\n/)
        .map((snippetLine) => `  ${snippetLine}`)
        .join('\n');
      const rootCause = escapeMarkdownProse(
        redactSecrets(resolveFindingRootCause(finding))
      );
      const remediation = escapeMarkdownProse(
        redactSecrets(resolveFindingRemediation(finding))
      );

      lines.push(
        `- [ ] **[${finding.severity.toUpperCase()}] ${safeRuleId} — ${safeTitle}** (${safeLocation})`,
        '',
        `  ${fence}`,
        indentedSnippet,
        `  ${fence}`,
        '',
        `  - **Root Cause**: ${rootCause}`,
        `  - **Remediation**: ${remediation}`,
        ''
      );
    }
  }

  lines.push('---', '', REPORT_FOOTER);

  return redactSecrets(lines.join('\n').trimEnd()) + '\n';
}
