import * as vscode from 'vscode';
import {
  formatIncompleteCoverageText,
  formatUnassessedCoverageText,
  getScoreVerdict,
} from '../scanner/coverage';
import type { ScanCoverageSummary, ScoreBreakdown } from '../types';

/** Command invoked when the user clicks the ShipSafe status bar item. */
export const SCAN_WORKSPACE_COMMAND = 'shipsafe.scanWorkspace';

function formatFindingSummary(score: ScoreBreakdown): string {
  if (score.totalFindings === 0) {
    return 'No security issues detected';
  }
  const parts = [
    `${score.criticalCount} critical`,
    `${score.highCount} high`,
    `${score.mediumCount} medium`,
  ];
  if (score.infoCount && score.infoCount > 0) {
    parts.push(`${score.infoCount} info`);
  }
  return parts.join(', ');
}

/**
 * Manages the ShipSafe Launch Readiness Score indicator in the VS Code status bar.
 */
export class ShipSafeStatusBar implements vscode.Disposable {
  private readonly item: vscode.StatusBarItem;

  constructor(item?: vscode.StatusBarItem) {
    this.item =
      item ??
      vscode.window.createStatusBarItem(
        'shipsafe.status',
        vscode.StatusBarAlignment.Left,
        100
      );
    this.item.name = 'ShipSafe Security Score';
    this.item.command = SCAN_WORKSPACE_COMMAND;
    this.setIdle();
    this.item.show();
  }

  /**
   * Show the ready state prior to an active scan.
   */
  setIdle(): void {
    this.item.text = '$(shield) ShipSafe: Ready';
    this.item.backgroundColor = undefined;
    this.item.color = undefined;
    this.item.tooltip = 'Click to run ShipSafe workspace scan';
    this.item.accessibilityInformation = {
      label: 'ShipSafe ready. Click to scan workspace.',
      role: 'button',
    };
  }

  /**
   * Show a spinning indicator while a workspace scan is running.
   */
  setScanning(detail?: string): void {
    this.item.text = '$(sync~spin) ShipSafe: Scanning...';
    this.item.backgroundColor = undefined;
    this.item.color = undefined;
    this.item.tooltip = detail ?? 'ShipSafe is scanning your workspace locally...';
    this.item.accessibilityInformation = {
      label: 'ShipSafe scanning workspace.',
      role: 'button',
    };
  }

  /**
   * Display the Launch Readiness Score (0–100) — or explicit `Not Assessed` when
   * `coverage.filesScanned === 0` — with theme-safe color coding and breakdown tooltip.
   */
  updateScore(
    score: ScoreBreakdown,
    coverage?: ScanCoverageSummary,
    ignoredCount = 0
  ): void {
    const filesScanned = coverage?.filesScanned;
    const isUnassessed =
      typeof filesScanned === 'number' && filesScanned <= 0 && score.totalFindings === 0;

    if (isUnassessed) {
      const unassessedNote = formatUnassessedCoverageText(
        coverage?.filesSkipped,
        coverage?.skipReasons
      );
      this.item.text = '$(shield) ShipSafe: Not Assessed';
      this.item.backgroundColor = undefined;
      this.item.color = undefined;
      this.item.tooltip = new vscode.MarkdownString(
        [
          '**ShipSafe: Not Assessed**',
          '',
          `- Coverage: **${unassessedNote}**`,
          '',
          '_Click to run ShipSafe workspace scan_',
        ].join('\n')
      );
      this.item.accessibilityInformation = {
        label: `ShipSafe Not Assessed: ${unassessedNote}. Click to scan workspace.`,
        role: 'button',
      };
      return;
    }

    const verdict = getScoreVerdict(score.score, filesScanned);
    const incompleteNote = formatIncompleteCoverageText(coverage?.skipReasons);

    this.item.text = `$(shield) ShipSafe: ${score.score}/100`;
    this.item.color = undefined;

    if (score.score < 50) {
      this.item.backgroundColor = new vscode.ThemeColor('statusBarItem.errorBackground');
    } else if (score.score < 80) {
      this.item.backgroundColor = new vscode.ThemeColor('statusBarItem.warningBackground');
    } else {
      this.item.backgroundColor = undefined;
    }

    const tooltipLines = [
      `**ShipSafe: ${score.score}/100** (${verdict.label})`,
      '',
      `- Critical: **${score.criticalCount}**`,
      `- High: **${score.highCount}**`,
      `- Medium: **${score.mediumCount}**`,
    ];
    if (score.infoCount && score.infoCount > 0) {
      tooltipLines.push(`- Info: **${score.infoCount}**`);
    }
    tooltipLines.push(`- Total Findings: **${score.totalFindings}**`);
    if (typeof filesScanned === 'number') {
      tooltipLines.push(`- Files Scanned: **${filesScanned}**`);
    }
    if (ignoredCount > 0) {
      tooltipLines.push(`- Suppressed (Ignored): **${ignoredCount}**`);
    }
    if (incompleteNote) {
      tooltipLines.push(`- Coverage: **Incomplete (${incompleteNote})**`);
    }
    tooltipLines.push('', '_Click to scan workspace_');

    this.item.tooltip = new vscode.MarkdownString(tooltipLines.join('\n'));

    this.item.accessibilityInformation = {
      label: `ShipSafe Score ${score.score} out of 100. ${formatFindingSummary(score)}.${ignoredCount > 0 ? ` ${ignoredCount} suppressed.` : ''}${incompleteNote ? ` Incomplete coverage: ${incompleteNote}.` : ''} Click to scan workspace.`,
      role: 'button',
    };
  }

  /**
   * Dispose the underlying VS Code StatusBarItem.
   */
  dispose(): void {
    this.item.dispose();
  }
}
