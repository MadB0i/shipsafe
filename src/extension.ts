import * as vscode from 'vscode';
import { redactSecrets } from './prompts/fixPromptBuilder';
import {
  calculateScore,
  deduplicateFindings,
  scanFile,
  scanWorkspace,
  sortFindings,
} from './scanner/engine';
import type { Finding, ScanResult, ScoreBreakdown } from './types';
import {
  COPY_FIX_PROMPT_COMMAND,
  ShipSafeCodeActionProvider,
} from './vscode/codeActions';
import { DiagnosticsManager } from './vscode/diagnostics';
import { SCAN_WORKSPACE_COMMAND, ShipSafeStatusBar } from './vscode/statusBar';

const SCAN_CURRENT_FILE_COMMAND = 'shipsafe.scanCurrentFile';
const SAVE_DEBOUNCE_MS = 300;
const MAX_OUTPUT_FINDINGS = 200;

interface WorkspaceScanOptions {
  readonly notify: boolean;
}

function toTimerKey(uri: vscode.Uri): string {
  const raw = uri.toString();
  return process.platform === 'win32' && uri.scheme === 'file' ? raw.toLowerCase() : raw;
}

function getLocalWorkspaceFolders(): readonly vscode.WorkspaceFolder[] {
  return (vscode.workspace.workspaceFolders ?? []).filter(
    (folder) => folder.uri.scheme === 'file'
  );
}

function mergeWorkspaceResults(
  results: readonly ScanResult[],
  startedAtMs: number
): ScanResult {
  if (results.length === 1) {
    return results[0];
  }

  const findings = sortFindings(
    deduplicateFindings(results.flatMap((result) => result.findings))
  );
  const filesScanned = results.reduce((sum, result) => sum + result.filesScanned, 0);
  const filesSkipped = results.reduce((sum, result) => sum + result.filesSkipped, 0);
  const ruleCount = results[0]?.ruleCount ?? 0;

  return {
    workspaceRoot: results[0]?.workspaceRoot ?? '',
    mode: 'workspace',
    scannedAt: new Date().toISOString(),
    durationMs: Date.now() - startedAtMs,
    filesScanned,
    filesSkipped,
    ruleCount,
    findings,
    score: calculateScore(findings),
  };
}

function formatFindingsBreakdown(score: ScoreBreakdown): string {
  if (score.totalFindings === 0) {
    return '0 findings (ready to ship!)';
  }
  const noun = score.totalFindings === 1 ? 'finding' : 'findings';
  return `${score.totalFindings} ${noun} (${score.criticalCount} critical, ${score.highCount} high, ${score.mediumCount} medium)`;
}

function isFindingLike(value: unknown): value is Finding {
  if (!value || typeof value !== 'object') {
    return false;
  }
  const candidate = value as Partial<Finding>;
  return (
    typeof candidate.id === 'string' &&
    typeof candidate.ruleId === 'string' &&
    typeof candidate.fixPrompt === 'string'
  );
}

/**
 * Coordinates ShipSafe scans, debounced save hooks, diagnostics, status bar,
 * output logging, and disposable resource cleanup.
 */
class ShipSafeExtensionController implements vscode.Disposable {
  private readonly outputChannel: vscode.OutputChannel;
  private readonly diagnostics: DiagnosticsManager;
  private readonly statusBar: ShipSafeStatusBar;
  private readonly pendingSaveTimers = new Map<string, ReturnType<typeof setTimeout>>();
  private readonly fileScanEpochs = new Map<string, number>();
  private readonly completedFileScans = new Map<
    string,
    { epoch: number; uri: vscode.Uri; result: ScanResult }
  >();
  private readonly disposables: vscode.Disposable[] = [];
  private globalEpoch = 0;
  private latestWorkspaceEpoch = 0;
  private disposed = false;

  constructor() {
    this.outputChannel = vscode.window.createOutputChannel('ShipSafe');
    this.diagnostics = new DiagnosticsManager();
    this.statusBar = new ShipSafeStatusBar();

    const codeActionProvider = new ShipSafeCodeActionProvider(this.diagnostics);

    this.disposables.push(
      this.outputChannel,
      this.diagnostics,
      this.statusBar,
      vscode.languages.registerCodeActionsProvider(
        { scheme: 'file' },
        codeActionProvider,
        { providedCodeActionKinds: ShipSafeCodeActionProvider.providedCodeActionKinds }
      ),
      vscode.commands.registerCommand(SCAN_WORKSPACE_COMMAND, () =>
        this.runWorkspaceScan({ notify: true })
      ),
      vscode.commands.registerCommand(SCAN_CURRENT_FILE_COMMAND, () =>
        this.runActiveFileScan()
      ),
      vscode.commands.registerCommand(COPY_FIX_PROMPT_COMMAND, (findingArg?: unknown) =>
        this.copyFixPrompt(findingArg)
      ),
      vscode.workspace.onDidSaveTextDocument((document) =>
        this.scheduleDebouncedSaveScan(document)
      ),
      vscode.workspace.onDidCloseTextDocument((document) =>
        this.cancelPendingSaveTimer(document.uri)
      )
    );
  }

  /**
   * Kick off a non-blocking workspace scan when the extension activates.
   */
  triggerInitialScan(): void {
    if (getLocalWorkspaceFolders().length === 0) {
      return;
    }

    void this.runWorkspaceScan({ notify: false }).catch((err: unknown) => {
      this.logError('Initial workspace scan failed', err);
    });
  }

  async runWorkspaceScan(options: WorkspaceScanOptions): Promise<void> {
    if (this.disposed) {
      return;
    }

    const folders = getLocalWorkspaceFolders();
    if (folders.length === 0) {
      this.statusBar.setIdle();
      if (options.notify) {
        void vscode.window.showInformationMessage(
          'ShipSafe: Open a local workspace folder to scan.'
        );
      }
      return;
    }

    const scanEpoch = ++this.globalEpoch;
    this.latestWorkspaceEpoch = scanEpoch;

    this.statusBar.setScanning(
      `Scanning ${folders.length} workspace folder${folders.length === 1 ? '' : 's'}...`
    );
    this.logLine(
      `Starting workspace scan across ${folders.length} folder(s): ${folders
        .map((f) => f.name)
        .join(', ')}`
    );

    const startedAt = Date.now();
    try {
      const results = await Promise.all(
        folders.map((folder) => scanWorkspace(folder.uri.fsPath))
      );

      if (this.disposed || scanEpoch !== this.latestWorkspaceEpoch) {
        return;
      }

      const combined = mergeWorkspaceResults(results, startedAt);
      let score = this.diagnostics.applyWorkspaceScan(combined);

      // Re-apply any single-file scans that started and completed after this workspace scan began
      // so newer edits on disk are never overwritten by an older workspace walk.
      for (const [key, entry] of this.completedFileScans) {
        if (entry.epoch > scanEpoch) {
          score = this.diagnostics.applyFileScan(entry.uri, entry.result);
        } else {
          this.completedFileScans.delete(key);
        }
      }

      this.statusBar.updateScore(score);
      this.logWorkspaceSummary(combined, score);

      if (options.notify) {
        this.showNotificationWithOutput(
          `ShipSafe: Launch Readiness Score ${score.score}/100 — ${formatFindingsBreakdown(score)}.`,
          score.totalFindings > 0
        );
      }
    } catch (err: unknown) {
      if (!this.disposed && scanEpoch === this.latestWorkspaceEpoch) {
        const currentFindings = this.diagnostics.getAllFindings();
        if (currentFindings.length > 0) {
          this.statusBar.updateScore(this.diagnostics.getScoreBreakdown());
        } else {
          this.statusBar.setIdle();
        }
        this.logError('Workspace scan failed', err);
        if (options.notify) {
          void vscode.window.showErrorMessage(
            'ShipSafe: Workspace scan failed. See the ShipSafe Output channel for details.'
          );
        }
      }
    }
  }

  private async runActiveFileScan(): Promise<void> {
    const editor = vscode.window.activeTextEditor;
    if (!editor) {
      void vscode.window.showInformationMessage('ShipSafe: Open a local file to scan.');
      return;
    }

    if (editor.document.uri.scheme !== 'file') {
      void vscode.window.showInformationMessage(
        'ShipSafe: Only saved local files on disk can be scanned.'
      );
      return;
    }

    await this.scanSingleDocument(editor.document, true);
  }

  private scheduleDebouncedSaveScan(document: vscode.TextDocument): void {
    if (this.disposed || document.uri.scheme !== 'file') {
      return;
    }

    const scanOnSave = vscode.workspace
      .getConfiguration('shipsafe', document.uri)
      .get<boolean>('scanOnSave', true);
    if (!scanOnSave) {
      return;
    }

    const key = toTimerKey(document.uri);
    const existingTimer = this.pendingSaveTimers.get(key);
    if (existingTimer !== undefined) {
      clearTimeout(existingTimer);
    }

    const timer = setTimeout(() => {
      this.pendingSaveTimers.delete(key);
      if (!this.disposed) {
        void this.scanSingleDocument(document, false);
      }
    }, SAVE_DEBOUNCE_MS);

    this.pendingSaveTimers.set(key, timer);
  }

  private cancelPendingSaveTimer(uri: vscode.Uri): void {
    const key = toTimerKey(uri);
    const existingTimer = this.pendingSaveTimers.get(key);
    if (existingTimer !== undefined) {
      clearTimeout(existingTimer);
      this.pendingSaveTimers.delete(key);
    }
  }

  private async scanSingleDocument(
    document: vscode.TextDocument,
    notify: boolean
  ): Promise<void> {
    if (this.disposed || document.uri.scheme !== 'file') {
      return;
    }

    const uriKey = toTimerKey(document.uri);
    const scanEpoch = ++this.globalEpoch;
    this.fileScanEpochs.set(uriKey, scanEpoch);

    const folder = vscode.workspace.getWorkspaceFolder(document.uri);
    const workspaceRoot =
      folder?.uri.scheme === 'file' ? folder.uri.fsPath : undefined;

    try {
      const result = await scanFile(document.uri.fsPath, workspaceRoot);

      if (
        this.disposed ||
        this.fileScanEpochs.get(uriKey) !== scanEpoch ||
        this.latestWorkspaceEpoch > scanEpoch
      ) {
        return;
      }

      this.completedFileScans.set(uriKey, {
        epoch: scanEpoch,
        uri: document.uri,
        result,
      });
      const updatedScore = this.diagnostics.applyFileScan(document.uri, result);
      this.statusBar.updateScore(updatedScore);

      const targetLabel = result.targetFile ?? document.fileName;
      if (result.filesSkipped > 0) {
        this.logLine(
          `Skipped ${targetLabel} (${result.durationMs}ms; ignored, binary, or >500KB). Workspace Score: ${updatedScore.score}/100.`
        );
        if (notify) {
          void vscode.window.showInformationMessage(
            `ShipSafe: Skipped ${targetLabel} (ignored, binary, or >500KB). Score: ${updatedScore.score}/100.`
          );
        }
        return;
      }

      this.logLine(
        `Scanned ${targetLabel} in ${result.durationMs}ms — ${result.findings.length} finding(s). Workspace Score: ${updatedScore.score}/100 (${formatFindingsBreakdown(updatedScore)}).`
      );
      this.logFindingsList(result.findings);

      if (notify) {
        const noun = result.findings.length === 1 ? 'finding' : 'findings';
        this.showNotificationWithOutput(
          `ShipSafe: Scanned ${targetLabel} — ${result.findings.length} ${noun} (Workspace Score ${updatedScore.score}/100).`,
          result.findings.length > 0
        );
      }
    } catch (err: unknown) {
      if (!this.disposed) {
        this.logError(`File scan failed for ${document.uri.fsPath}`, err);
        if (notify) {
          void vscode.window.showErrorMessage(
            'ShipSafe: File scan failed. See the ShipSafe Output channel for details.'
          );
        }
      }
    }
  }

  private async copyFixPrompt(findingArg?: unknown): Promise<void> {
    if (this.disposed) {
      return;
    }

    const target = this.resolveTargetFinding(findingArg);
    if (!target) {
      const hasAnyFindings = this.diagnostics.getAllFindings().length > 0;
      const message = hasAnyFindings
        ? 'ShipSafe: Move cursor onto a flagged line or open a file with ShipSafe findings.'
        : 'ShipSafe: No security findings to copy. Run "ShipSafe: Scan Workspace" first.';
      void vscode.window.showInformationMessage(message);
      return;
    }

    const safePrompt = redactSecrets(target.fixPrompt);
    await vscode.env.clipboard.writeText(safePrompt);

    this.logLine(
      `Copied AI fix prompt for [${target.ruleId}] (${target.relativePath}:${target.line}).`
    );
    void vscode.window.showInformationMessage(
      `ShipSafe: Copied AI fix prompt for [${target.ruleId}] (secrets redacted).`
    );
  }

  private resolveTargetFinding(findingArg?: unknown): Finding | undefined {
    if (isFindingLike(findingArg)) {
      return findingArg;
    }

    const editor = vscode.window.activeTextEditor;
    if (editor) {
      const atCursor = this.diagnostics.findFindingAtPosition(
        editor.document.uri,
        editor.selection.active
      );
      if (atCursor) {
        return atCursor;
      }

      const inActiveFile = this.diagnostics.getFindingsForUri(editor.document.uri);
      if (inActiveFile.length > 0) {
        return inActiveFile[0];
      }

      return undefined;
    }

    return this.diagnostics.getAllFindings()[0];
  }

  private showNotificationWithOutput(message: string, offerOutputAction: boolean): void {
    if (!offerOutputAction) {
      void vscode.window.showInformationMessage(message);
      return;
    }

    void vscode.window
      .showInformationMessage(message, 'Show Output')
      .then((selected) => {
        if (selected === 'Show Output' && !this.disposed) {
          this.outputChannel.show(true);
        }
      });
  }

  private logWorkspaceSummary(result: ScanResult, score: ScoreBreakdown): void {
    this.logLine(
      `Workspace scan complete in ${result.durationMs}ms — ${result.filesScanned} file(s) scanned, ${result.filesSkipped} skipped, Launch Readiness Score: ${score.score}/100 (${formatFindingsBreakdown(score)}).`
    );
    this.logFindingsList(result.findings);
  }

  private logFindingsList(findings: readonly Finding[]): void {
    const visible = findings.slice(0, MAX_OUTPUT_FINDINGS);
    for (const finding of visible) {
      const safeMessage = redactSecrets(finding.message);
      const safeSnippet = redactSecrets(finding.snippet);
      this.outputChannel.appendLine(
        `  - [${finding.severity.toUpperCase()}] [${finding.ruleId}] ${finding.relativePath}:${finding.line}:${finding.column} — ${safeMessage}${safeSnippet ? ` | Snippet: ${safeSnippet}` : ''}`
      );
    }
    if (findings.length > MAX_OUTPUT_FINDINGS) {
      this.outputChannel.appendLine(
        `  ... and ${findings.length - MAX_OUTPUT_FINDINGS} additional finding(s).`
      );
    }
  }

  private logLine(message: string): void {
    if (!this.disposed) {
      this.outputChannel.appendLine(`[${new Date().toISOString()}] ${message}`);
    }
  }

  private logError(contextMessage: string, err: unknown): void {
    const detail = err instanceof Error ? err.message : String(err);
    this.logLine(`ERROR: ${contextMessage}: ${redactSecrets(detail)}`);
  }

  dispose(): void {
    if (this.disposed) {
      return;
    }
    this.disposed = true;

    for (const timer of this.pendingSaveTimers.values()) {
      clearTimeout(timer);
    }
    this.pendingSaveTimers.clear();
    this.fileScanEpochs.clear();
    this.completedFileScans.clear();

    for (let i = this.disposables.length - 1; i >= 0; i--) {
      this.disposables[i].dispose();
    }
    this.disposables.length = 0;
  }
}

let activeController: ShipSafeExtensionController | undefined;

/**
 * Activate the ShipSafe VS Code extension: register diagnostics, quick fixes,
 * status bar, commands, debounced save scanning, and run an initial workspace scan.
 */
export function activate(context: vscode.ExtensionContext): void {
  activeController?.dispose();
  const controller = new ShipSafeExtensionController();
  activeController = controller;
  context.subscriptions.push(controller);

  controller.triggerInitialScan();
}

/**
 * Cleanup hook invoked by VS Code when the extension is deactivated.
 */
export function deactivate(): void {
  activeController?.dispose();
  activeController = undefined;
}
