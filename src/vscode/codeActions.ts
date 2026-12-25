import * as vscode from 'vscode';
import type { Finding } from '../types';
import { DiagnosticsManager, SHIPSAFE_DIAGNOSTIC_SOURCE } from './diagnostics';

/** Command ID executed by the ShipSafe Quick Fix code action. */
export const COPY_FIX_PROMPT_COMMAND = 'shipsafe.copyFixPrompt';

/** Command ID executed to suppress a finding via inline `shipsafe-ignore` comment. */
export const IGNORE_FINDING_COMMAND = 'shipsafe.ignoreFinding';

/** Command ID executed when a Free-tier user selects a Quick Fix on a Pro rule. */
export const UNLOCK_PRO_COMMAND = 'shipsafe.upgradeToPro';

const QUICK_FIX_TITLE = 'ShipSafe: Copy AI Fix Prompt';
const IGNORE_LINE_TITLE = 'ShipSafe: Ignore finding on this line';
const UNLOCK_PRO_TITLE = 'ShipSafe: Unlock Pro to Copy AI Fix Prompt';

/**
 * Provides 1-click "ShipSafe: Copy AI Fix Prompt" Quick Fix code actions
 * on any diagnostic emitted by ShipSafe, or an Unlock Pro prompt on gated Pro rules.
 */
export class ShipSafeCodeActionProvider implements vscode.CodeActionProvider {
  static readonly providedCodeActionKinds = [vscode.CodeActionKind.QuickFix];

  constructor(
    private readonly diagnostics: DiagnosticsManager,
    private readonly isPro: () => boolean = () => true
  ) {}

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
    const proUnlocked = this.isPro();

    const actions: vscode.CodeAction[] = [];

    items.forEach(({ finding, diagnostics }, index) => {
      const isLockedPro = finding.tier === 'pro' && !proUnlocked;
      const baseTitle = isLockedPro ? UNLOCK_PRO_TITLE : QUICK_FIX_TITLE;
      const title = hasMultiple ? `${baseTitle} (${finding.ruleId})` : baseTitle;
      const action = new vscode.CodeAction(title, vscode.CodeActionKind.QuickFix);
      action.diagnostics = diagnostics;
      action.isPreferred = index === 0;
      action.command = {
        command: isLockedPro ? UNLOCK_PRO_COMMAND : COPY_FIX_PROMPT_COMMAND,
        title: baseTitle,
        arguments: [finding],
      };
      actions.push(action);

      const ignoreTitle = hasMultiple
        ? `${IGNORE_LINE_TITLE} (${finding.ruleId})`
        : IGNORE_LINE_TITLE;
      const ignoreAction = new vscode.CodeAction(ignoreTitle, vscode.CodeActionKind.QuickFix);
      ignoreAction.diagnostics = diagnostics;
      ignoreAction.command = {
        command: IGNORE_FINDING_COMMAND,
        title: ignoreTitle,
        arguments: [finding],
      };
      actions.push(ignoreAction);
    });

    return actions;
  }
}
