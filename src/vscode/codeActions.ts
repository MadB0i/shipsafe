import * as vscode from 'vscode';
import type { Finding } from '../types';
import { DiagnosticsManager, SHIPSAFE_DIAGNOSTIC_SOURCE } from './diagnostics';

/** Command ID executed by the ShipSafe Quick Fix code action. */
export const COPY_FIX_PROMPT_COMMAND = 'shipsafe.copyFixPrompt';

const QUICK_FIX_TITLE = 'ShipSafe: Copy AI Fix Prompt';

/**
 * Provides 1-click "ShipSafe: Copy AI Fix Prompt" Quick Fix code actions
 * on any diagnostic emitted by ShipSafe.
 */
export class ShipSafeCodeActionProvider implements vscode.CodeActionProvider {
  static readonly providedCodeActionKinds = [vscode.CodeActionKind.QuickFix];

  constructor(private readonly diagnostics: DiagnosticsManager) {}

  provideCodeActions(
    document: vscode.TextDocument,
    _range: vscode.Range | vscode.Selection,
    context: vscode.CodeActionContext,
    _token: vscode.CancellationToken
  ): vscode.CodeAction[] {
    if (
      context.only &&
      !context.only.contains(vscode.CodeActionKind.QuickFix) &&
      !vscode.CodeActionKind.QuickFix.contains(context.only)
    ) {
      return [];
    }

    const groupedByFinding = new Map<
      string,
      { finding: Finding; diagnostics: vscode.Diagnostic[] }
    >();

    for (const diagnostic of context.diagnostics) {
      if (diagnostic.source !== SHIPSAFE_DIAGNOSTIC_SOURCE) {
        continue;
      }

      const finding = this.diagnostics.findFindingForDiagnostic(document.uri, diagnostic);
      if (!finding) {
        continue;
      }

      const existing = groupedByFinding.get(finding.id);
      if (existing) {
        existing.diagnostics.push(diagnostic);
      } else {
        groupedByFinding.set(finding.id, { finding, diagnostics: [diagnostic] });
      }
    }

    if (groupedByFinding.size === 0) {
      return [];
    }

    const items = Array.from(groupedByFinding.values());
    const hasMultiple = items.length > 1;

    return items.map(({ finding, diagnostics }, index) => {
      const title = hasMultiple
        ? `${QUICK_FIX_TITLE} (${finding.ruleId})`
        : QUICK_FIX_TITLE;
      const action = new vscode.CodeAction(title, vscode.CodeActionKind.QuickFix);
      action.diagnostics = diagnostics;
      action.isPreferred = index === 0;
      action.command = {
        command: COPY_FIX_PROMPT_COMMAND,
        title: QUICK_FIX_TITLE,
        arguments: [finding],
      };
      return action;
    });
  }
}
