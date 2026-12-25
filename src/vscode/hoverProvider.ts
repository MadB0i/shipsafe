import * as vscode from 'vscode';
import { redactSecrets } from '../prompts/fixPromptBuilder';
import { COPY_FIX_PROMPT_COMMAND, IGNORE_FINDING_COMMAND, UNLOCK_PRO_COMMAND } from './codeActions';
import type { DiagnosticsManager } from './diagnostics';

/**
 * Native VS Code hover tooltip surfacing rule ID, explanation, redacted context,
 * and direct command links (`Copy Redacted Fix` / `Ignore Line`) without forcing
 * users into the sidebar webview.
 */
export class ShipSafeHoverProvider implements vscode.HoverProvider {
  constructor(
    private readonly diagnostics: DiagnosticsManager,
    private readonly isPro: () => boolean = () => true
  ) {}

  provideHover(
    document: vscode.TextDocument,
    position: vscode.Position,
    _token: vscode.CancellationToken
  ): vscode.Hover | undefined {
    const finding = this.diagnostics.findFindingAtPosition(document.uri, position);
    if (!finding) {
      return undefined;
    }

    const proUnlocked = this.isPro();
    const isLockedPro = finding.tier === 'pro' && !proUnlocked;
    const severityLabel = finding.severity.toUpperCase();
    const safeExplanation = redactSecrets(finding.explanation || finding.message);

    const encodedArgs = encodeURIComponent(JSON.stringify([finding.id]));
    const fixCommand = isLockedPro
      ? `[Unlock Pro](command:${UNLOCK_PRO_COMMAND})`
      : `[Copy Redacted Fix](command:${COPY_FIX_PROMPT_COMMAND}?${encodedArgs})`;
    const ignoreCommand = `[Ignore Line](command:${IGNORE_FINDING_COMMAND}?${encodedArgs})`;

    const lines = [
      `**ShipSafe \`[${finding.ruleId}]\`** — ${finding.title} (\`${severityLabel}\`)`,
      '',
      safeExplanation,
      '',
      `${fixCommand} · ${ignoreCommand}`,
    ];

    const markdown = new vscode.MarkdownString(lines.join('\n'));
    markdown.isTrusted = true;

    const range = new vscode.Range(
      Math.max(0, finding.line - 1),
      Math.max(0, finding.column - 1),
      Math.max(0, finding.endLine - 1),
      Math.max(0, finding.endColumn - 1)
    );

    return new vscode.Hover(markdown, range);
  }
}
