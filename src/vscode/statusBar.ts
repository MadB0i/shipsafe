import * as vscode from 'vscode';
import type { ScoreBreakdown } from '../types';

/** Command invoked when the user clicks the ShipSafe status bar item. */
export const SCAN_WORKSPACE_COMMAND = 'shipsafe.scanWorkspace';

function formatFindingSummary(score: ScoreBreakdown): string {
  if (score.totalFindings === 0) {
    return 'No security issues detected';
  }
  return `${score.criticalCount} critical, ${score.highCount} high, ${score.mediumCount} medium`;
}

function getScoreBadgeLabel(score: number): string {
  if (score >= 80) {
    return 'Healthy';
  }
  if (score >= 50) {
    return 'Needs Attention';
  }
  return 'High Risk';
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
   * Display the Launch Readiness Score (0–100) with theme-safe color coding and breakdown tooltip.
   */
  updateScore(score: ScoreBreakdown): void {
    this.item.text = `$(shield) ShipSafe: ${score.score}/100`;
    this.item.color = undefined;

    if (score.score < 50) {
      this.item.backgroundColor = new vscode.ThemeColor('statusBarItem.errorBackground');
    } else if (score.score < 80) {
      this.item.backgroundColor = new vscode.ThemeColor('statusBarItem.warningBackground');
    } else {
      this.item.backgroundColor = undefined;
    }

    const tooltip = new vscode.MarkdownString(
      [
        `**ShipSafe Launch Readiness Score: ${score.score}/100** (${getScoreBadgeLabel(score.score)})`,
        '',
        `- Critical: **${score.criticalCount}**`,
        `- High: **${score.highCount}**`,
        `- Medium: **${score.mediumCount}**`,
        `- Total Findings: **${score.totalFindings}**`,
        '',
        '_Click to run ShipSafe workspace scan_',
      ].join('\n')
    );
    this.item.tooltip = tooltip;

    this.item.accessibilityInformation = {
      label: `ShipSafe Launch Readiness Score ${score.score} out of 100. ${formatFindingSummary(score)}. Click to scan workspace.`,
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
