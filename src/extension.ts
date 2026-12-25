import * as fs from 'node:fs';
import * as path from 'node:path';
import * as vscode from 'vscode';
import { installPreCommitHook } from './git/preCommitHook';
import { DODO_CHECKOUT_URL, PRO_PRICE_LABEL } from './licensing/config';
import { LicenseService } from './licensing/licenseService';
import { buildMasterFixPrompt, redactSecrets } from './prompts/fixPromptBuilder';
import { buildMarkdownReport } from './reports/markdownReport';
import { ALL_RULES } from './rules';
import {
  formatIncompleteCoverageText,
  formatUnassessedCoverageText,
} from './scanner/coverage';
import {
  calculateScore,
  deduplicateFindings,
  scanFile,
  scanWorkspace,
  sortFindings,
} from './scanner/engine';
import { MAX_FILE_SIZE_BYTES } from './scanner/fileWalker';
import { formatIgnoreComment } from './scanner/suppression';
import type {
  Finding,
  ScanOptions,
  ScanResult,
  ScoreBreakdown,
  SkipReasonCounts,
  SkippedFileReason,
} from './types';
import {
  COPY_FIX_PROMPT_COMMAND,
  IGNORE_FINDING_COMMAND,
  ShipSafeCodeActionProvider,
  UNLOCK_PRO_COMMAND,
} from './vscode/codeActions';
import { DiagnosticsManager } from './vscode/diagnostics';
import { ShipSafeHoverProvider } from './vscode/hoverProvider';
import {
  type OpenFindingPayload,
  ShipSafeSidebarProvider,
} from './vscode/sidebarProvider';
import { SCAN_WORKSPACE_COMMAND, ShipSafeStatusBar } from './vscode/statusBar';

const SCAN_CURRENT_FILE_COMMAND = 'shipsafe.scanCurrentFile';
const OPEN_DASHBOARD_COMMAND = 'shipsafe.openDashboard';
const COPY_ALL_FIX_PROMPTS_COMMAND = 'shipsafe.copyAllFixPrompts';
const EXPORT_REPORT_COMMAND = 'shipsafe.exportReport';
const ACTIVATE_LICENSE_COMMAND = 'shipsafe.activateLicense';
const DEACTIVATE_LICENSE_COMMAND = 'shipsafe.deactivateLicense';
const INSTALL_PRE_COMMIT_HOOK_COMMAND = 'shipsafe.installPreCommitHook';
const SAVE_DEBOUNCE_MS = 300;
const MAX_OUTPUT_FINDINGS = 200;
const VALID_RULE_ID_RE = /^SS-(?:SEC|CFG)-\d{3}$/;
const NON_COMMENT_JSON_EXTENSIONS: ReadonlySet<string> = new Set([
  '.json',
  '.jsonc',
  '.ipynb',
]);

interface WorkspaceScanOptions {
  readonly notify: boolean;
}

interface TrackedScanMetadata {
  readonly workspaceRoot: string;
  readonly mode: 'workspace' | 'file';
  readonly targetFile?: string;
  readonly filesScanned: number;
  readonly filesSkipped: number;
  readonly skipReasons?: SkipReasonCounts;
  readonly ignoredCount?: number;
  readonly ruleCount: number;
  readonly durationMs: number;
  readonly scannedAt: string;
}

function getScanOptionsFromConfig(scope?: vscode.Uri): ScanOptions {
  const cfg = vscode.workspace.getConfiguration('shipsafe', scope);
  const rawIgnorePaths = cfg.get<unknown>('ignorePaths', []);
  const extraIgnoreGlobs = Array.isArray(rawIgnorePaths)
    ? rawIgnorePaths.filter((entry): entry is string => typeof entry === 'string' && entry.trim().length > 0)
    : [];
  const rawMaxKb = cfg.get<number>('maxFileSizeKb', Math.round(MAX_FILE_SIZE_BYTES / 1024));
  const clampedMaxKb =
    typeof rawMaxKb === 'number' && Number.isFinite(rawMaxKb)
      ? Math.max(50, Math.min(5120, Math.round(rawMaxKb)))
      : Math.round(MAX_FILE_SIZE_BYTES / 1024);
  return {
    maxFileSizeBytes: clampedMaxKb * 1024,
    ...(extraIgnoreGlobs.length > 0 ? { extraIgnoreGlobs } : {}),
  };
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

function getWorkspaceDisplayName(
  folders: readonly vscode.WorkspaceFolder[]
): string | undefined {
  if (folders.length === 0) {
    return undefined;
  }
  if (folders.length === 1) {
    return folders[0].name;
  }
  return `${folders[0].name} (+${folders.length - 1})`;
}

function normalizePathForComparison(targetPath: string): string {
  const resolved = path.resolve(targetPath);
  return process.platform === 'win32' ? resolved.toLowerCase() : resolved;
}

function pathsEqual(leftPath: string, rightPath: string): boolean {
  return normalizePathForComparison(leftPath) === normalizePathForComparison(rightPath);
}

function isPathInsideDirectory(targetPath: string, rootDir: string): boolean {
  const normalizedTarget = normalizePathForComparison(targetPath);
  const normalizedRoot = normalizePathForComparison(rootDir);
  if (normalizedTarget === normalizedRoot) {
    return false;
  }
  const rootWithSep = normalizedRoot.endsWith(path.sep)
    ? normalizedRoot
    : `${normalizedRoot}${path.sep}`;
  return normalizedTarget.startsWith(rootWithSep);
}

function isRealPathInsideDirectory(targetPath: string, rootDir: string): boolean {
  let realRoot: string;
  try {
    realRoot = fs.realpathSync(rootDir);
  } catch {
    return false;
  }

  try {
    const realTarget = fs.realpathSync(targetPath);
    return isPathInsideDirectory(realTarget, realRoot);
  } catch {
    // Target leaf may not exist yet: resolve deepest existing ancestor to catch parent symlinks.
    const resolvedTarget = path.resolve(targetPath);
    let cursor = resolvedTarget;
    const suffix: string[] = [];
    while (true) {
      const parent = path.dirname(cursor);
      if (parent === cursor) {
        return false;
      }
      suffix.unshift(path.basename(cursor));
      cursor = parent;
      try {
        const realAncestor = fs.realpathSync(cursor);
        const reconstructed = path.join(realAncestor, ...suffix);
        return isPathInsideDirectory(reconstructed, realRoot);
      } catch {
        // Keep walking up
      }
    }
  }
}

function isUnsafeNavigationPath(filePath: string): boolean {
  const trimmed = filePath.trim();
  if (!trimmed || filePath.includes('\0') || trimmed !== filePath) {
    return true;
  }
  // Reject UNC/network or extended-length paths (e.g. \\server\share, //server/share, \\?\C:\...).
  if (/^(?:\\\\|\/\/)/.test(trimmed)) {
    return true;
  }
  // Reject parent-directory traversal segments.
  if (/(?:^|[\\/])\.\.(?:[\\/]|$)/.test(trimmed)) {
    return true;
  }
  // Allow Windows drive letters (e.g. "C:\..." or "C:/...") but reject URI schemes.
  if (/^[a-zA-Z]:[\\/]/.test(trimmed)) {
    return false;
  }
  return /^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(trimmed);
}

function toZeroBasedCoord(value: number | undefined, fallback = 0): number {
  if (typeof value !== 'number' || !Number.isFinite(value)) {
    return fallback;
  }
  return Math.max(0, Math.floor(value) - 1);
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
  const ignoredCount = results.reduce((sum, result) => sum + (result.ignoredCount ?? 0), 0);
  const mergedReasons: Partial<Record<SkippedFileReason, number>> = {};
  for (const result of results) {
    if (!result.skipReasons) {
      continue;
    }
    for (const [reason, count] of Object.entries(result.skipReasons) as Array<
      [SkippedFileReason, number | undefined]
    >) {
      if (typeof count === 'number' && count > 0) {
        mergedReasons[reason] = (mergedReasons[reason] ?? 0) + count;
      }
    }
  }
  const ruleCount = results[0]?.ruleCount ?? 0;

  return {
    workspaceRoot: results[0]?.workspaceRoot ?? '',
    mode: 'workspace',
    scannedAt: new Date().toISOString(),
    durationMs: Date.now() - startedAtMs,
    filesScanned,
    filesSkipped,
    skipReasons: mergedReasons,
    ...(ignoredCount > 0 ? { ignoredCount } : {}),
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
 * sidebar Webview dashboard, output logging, and disposable resource cleanup.
 */
class ShipSafeExtensionController implements vscode.Disposable {
  private readonly outputChannel: vscode.OutputChannel;
  private readonly licenseService: LicenseService;
  private readonly diagnostics: DiagnosticsManager;
  private readonly statusBar: ShipSafeStatusBar;
  private readonly sidebarProvider: ShipSafeSidebarProvider;
  private readonly pendingSaveTimers = new Map<string, ReturnType<typeof setTimeout>>();
  private readonly fileScanEpochs = new Map<string, number>();
  private readonly completedFileScans = new Map<
    string,
    { epoch: number; uri: vscode.Uri; result: ScanResult }
  >();
  private readonly staleTooLargeUris = new Set<string>();
  private readonly disposables: vscode.Disposable[] = [];
  private globalEpoch = 0;
  private latestWorkspaceEpoch = 0;
  private hasCompletedScan = false;
  private lastScanMetadata: TrackedScanMetadata | undefined;
  private disposed = false;

  constructor(extensionUri: vscode.Uri, secrets?: vscode.SecretStorage) {
    this.outputChannel = vscode.window.createOutputChannel('ShipSafe');
    this.licenseService = new LicenseService(secrets);
    this.diagnostics = new DiagnosticsManager();
    this.statusBar = new ShipSafeStatusBar();
    this.sidebarProvider = new ShipSafeSidebarProvider(extensionUri, {
      onScanWorkspace: () => this.runWorkspaceScan({ notify: true }),
      onOpenFinding: (payload) => this.openFinding(payload),
      onCopyFixPrompt: (findingId) => this.copyFixPromptById(findingId),
      onIgnoreFinding: (findingId) => this.ignoreFindingOnLine(findingId),
      onCopyAllFixPrompts: () => this.copyAllFixPrompts(),
      onExportReport: () => this.exportReport(),
      onActivateLicense: () => this.activateLicense(),
      onDeactivateLicense: () => this.deactivateLicense(),
      onUpgradeToPro: () => this.upgradeToPro(),
      onInstallPreCommitHook: () => this.installPreCommitHookCommand(),
      onHandlerError: (action, err) =>
        this.logError(`Sidebar action "${action}" failed`, err),
    });

    this.sidebarProvider.setEntitlement(this.licenseService.getEntitlement());

    const initialWorkspaceName = getWorkspaceDisplayName(getLocalWorkspaceFolders());
    if (initialWorkspaceName) {
      this.sidebarProvider.setIdle(initialWorkspaceName);
    }

    const codeActionProvider = new ShipSafeCodeActionProvider(
      this.diagnostics,
      () => this.licenseService.isPro()
    );
    const hoverProvider = new ShipSafeHoverProvider(
      this.diagnostics,
      () => this.licenseService.isPro()
    );

    const entitlementSub = this.licenseService.onDidChangeEntitlement((entitlement) => {
      if (!this.disposed) {
        this.sidebarProvider.setEntitlement(entitlement);
      }
    });

    this.disposables.push(
      this.outputChannel,
      this.licenseService,
      entitlementSub,
      this.diagnostics,
      this.statusBar,
      this.sidebarProvider,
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
      vscode.commands.registerCommand(IGNORE_FINDING_COMMAND, (findingArg?: unknown) =>
        this.ignoreFindingOnLine(findingArg)
      ),
      vscode.commands.registerCommand(OPEN_DASHBOARD_COMMAND, () =>
        this.openDashboard()
      ),
      vscode.commands.registerCommand(COPY_ALL_FIX_PROMPTS_COMMAND, () =>
        this.copyAllFixPrompts()
      ),
      vscode.commands.registerCommand(EXPORT_REPORT_COMMAND, () =>
        this.exportReport()
      ),
      vscode.commands.registerCommand(ACTIVATE_LICENSE_COMMAND, () =>
        this.activateLicense()
      ),
      vscode.commands.registerCommand(DEACTIVATE_LICENSE_COMMAND, () =>
        this.deactivateLicense()
      ),
      vscode.commands.registerCommand(UNLOCK_PRO_COMMAND, () =>
        this.upgradeToPro()
      ),
      vscode.commands.registerCommand(INSTALL_PRE_COMMIT_HOOK_COMMAND, () =>
        this.installPreCommitHookCommand()
      ),
      vscode.workspace.onDidSaveTextDocument((document) =>
        this.scheduleDebouncedSaveScan(document)
      ),
      vscode.workspace.onDidCloseTextDocument((document) =>
        this.cancelPendingSaveTimer(document.uri)
      )
    );

    if (typeof vscode.languages.registerHoverProvider === 'function') {
      this.disposables.push(
        vscode.languages.registerHoverProvider({ scheme: 'file' }, hoverProvider)
      );
    }

    if (typeof vscode.workspace.onDidDeleteFiles === 'function') {
      this.disposables.push(
        vscode.workspace.onDidDeleteFiles((event) =>
          this.handleDeletedFiles(event.files)
        )
      );
    }

    if (typeof vscode.workspace.onDidRenameFiles === 'function') {
      this.disposables.push(
        vscode.workspace.onDidRenameFiles((event) =>
          this.handleRenamedFiles(event.files)
        )
      );
    }

    if (typeof vscode.window.registerWebviewViewProvider === 'function') {
      this.disposables.push(
        vscode.window.registerWebviewViewProvider(
          ShipSafeSidebarProvider.viewType,
          this.sidebarProvider,
          { webviewOptions: { retainContextWhenHidden: true } }
        )
      );
    }
  }

  /**
   * Load persisted license entitlement locally and kick off a non-blocking
   * workspace scan when the extension activates.
   */
  triggerInitialScan(): void {
    void this.initializeAndScan().catch((err: unknown) => {
      this.logError('Initial startup scan failed', err);
    });
  }

  private async initializeAndScan(): Promise<void> {
    if (this.disposed) {
      return;
    }

    const entitlement = await this.licenseService.loadEntitlement();
    if (this.disposed) {
      return;
    }
    this.sidebarProvider.setEntitlement(entitlement);

    // Proactively revalidate expired offline cache so paying users aren't silently downgraded
    if (this.licenseService.needsRevalidation()) {
      void this.revalidateExpiredLicense().catch((err: unknown) => {
        this.logError('Background license revalidation failed', err);
      });
    }

    if (
      this.latestWorkspaceEpoch > 0 ||
      this.hasCompletedScan ||
      getLocalWorkspaceFolders().length === 0
    ) {
      return;
    }

    await this.runWorkspaceScan({ notify: false });
  }

  private async revalidateExpiredLicense(): Promise<void> {
    if (this.disposed || !this.licenseService.needsRevalidation()) {
      return;
    }
    const result = await this.licenseService.validateStoredLicense();
    if (this.disposed) {
      return;
    }
    this.sidebarProvider.setEntitlement(result.entitlement);
    if (result.success) {
      this.logLine('Revalidated ShipSafe Pro license after 7-day offline cache.');
      return;
    }
    this.logLine(`Pro license revalidation failed: ${result.message}`);
    void vscode.window.showInformationMessage(
      `ShipSafe Pro: ${result.message} Run "ShipSafe: Activate Pro License" to refresh.`
    );
  }

  async runWorkspaceScan(options: WorkspaceScanOptions): Promise<void> {
    if (this.disposed) {
      return;
    }

    const folders = getLocalWorkspaceFolders();
    if (folders.length === 0) {
      this.statusBar.setIdle();
      this.sidebarProvider.setIdle();
      if (options.notify) {
        void vscode.window.showInformationMessage(
          'ShipSafe: Open a local workspace folder to scan.'
        );
      }
      return;
    }

    const scanEpoch = ++this.globalEpoch;
    this.latestWorkspaceEpoch = scanEpoch;
    const workspaceName = getWorkspaceDisplayName(folders);

    this.statusBar.setScanning(
      `Scanning ${folders.length} workspace folder${folders.length === 1 ? '' : 's'}...`
    );
    this.sidebarProvider.setScanning({ workspaceName });
    this.logLine(
      `Starting workspace scan across ${folders.length} folder(s): ${folders
        .map((f) => f.name)
        .join(', ')}`
    );

    const startedAt = Date.now();
    try {
      const results = await Promise.all(
        folders.map((folder) =>
          scanWorkspace(folder.uri.fsPath, getScanOptionsFromConfig(folder.uri))
        )
      );

      if (this.disposed || scanEpoch !== this.latestWorkspaceEpoch) {
        return;
      }

      this.staleTooLargeUris.clear();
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

      const allFindings = this.diagnostics.getAllFindings();
      this.hasCompletedScan = true;
      this.lastScanMetadata = {
        workspaceRoot: combined.workspaceRoot,
        mode: 'workspace',
        filesScanned: combined.filesScanned,
        filesSkipped: combined.filesSkipped,
        skipReasons: combined.skipReasons,
        ...(combined.ignoredCount ? { ignoredCount: combined.ignoredCount } : {}),
        ruleCount: combined.ruleCount || ALL_RULES.length,
        durationMs: combined.durationMs,
        scannedAt: combined.scannedAt || new Date().toISOString(),
      };

      const coverageSummary = {
        filesScanned: combined.filesScanned,
        filesSkipped: combined.filesSkipped,
        skipReasons: combined.skipReasons,
      };
      this.statusBar.updateScore(score, coverageSummary, combined.ignoredCount ?? 0);
      this.sidebarProvider.updateFromScan(combined, {
        workspaceName,
        findings: allFindings,
        score,
        ignoredCount: combined.ignoredCount,
      });
      this.logWorkspaceSummary(combined, score);

      if (options.notify) {
        if (combined.filesScanned <= 0 && score.totalFindings === 0) {
          const unassessedNote = formatUnassessedCoverageText(
            combined.filesSkipped,
            combined.skipReasons
          );
          void vscode.window.showInformationMessage(
            `ShipSafe: Not assessed — ${unassessedNote}.`
          );
        } else {
          const incompleteNote = formatIncompleteCoverageText(combined.skipReasons);
          this.showNotificationWithOutput(
            `ShipSafe: Launch Readiness Score ${score.score}/100 — ${formatFindingsBreakdown(score)}${incompleteNote ? ` (${incompleteNote})` : ''}.`,
            score.totalFindings > 0
          );
        }
      }
    } catch (err: unknown) {
      if (!this.disposed && scanEpoch === this.latestWorkspaceEpoch) {
        const currentFindings = this.diagnostics.getAllFindings();
        if (currentFindings.length > 0) {
          this.statusBar.updateScore(this.diagnostics.getScoreBreakdown());
        } else {
          this.statusBar.setIdle();
        }
        this.sidebarProvider.setError(
          'Workspace scan failed. See the ShipSafe Output channel for details.',
          workspaceName
        );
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
      const scanOptions = getScanOptionsFromConfig(document.uri);
      const result = await scanFile(document.uri.fsPath, workspaceRoot, scanOptions);

      if (
        this.disposed ||
        this.fileScanEpochs.get(uriKey) !== scanEpoch ||
        this.latestWorkspaceEpoch > scanEpoch
      ) {
        return;
      }

      const isTooLargeSkip = (result.skipReasons?.['too-large'] ?? 0) > 0;
      const isExcludedSkip = (result.skipReasons?.shipsafeignore ?? 0) > 0;

      const effectiveFilesScanned =
        this.lastScanMetadata && this.lastScanMetadata.filesScanned > 0
          ? this.lastScanMetadata.filesScanned
          : result.filesScanned;
      const effectiveFilesSkipped =
        this.lastScanMetadata?.filesSkipped ?? result.filesSkipped;
      const priorSkipReasons = this.lastScanMetadata?.skipReasons ?? {};

      // When a file crosses the size limit on save, DO NOT wipe existing diagnostics
      // (which would falsely inflate the Launch Readiness Score toward 100/100).
      let updatedScore: ScoreBreakdown;
      let effectiveSkipReasons: SkipReasonCounts;
      if (isTooLargeSkip) {
        const added = this.staleTooLargeUris.has(uriKey) ? 0 : 1;
        this.staleTooLargeUris.add(uriKey);
        effectiveSkipReasons = {
          ...priorSkipReasons,
          'too-large': (priorSkipReasons['too-large'] ?? 0) + added,
        };
        updatedScore = this.diagnostics.getScoreBreakdown();
      } else {
        this.staleTooLargeUris.delete(uriKey);
        this.completedFileScans.set(uriKey, {
          epoch: scanEpoch,
          uri: document.uri,
          result,
        });
        effectiveSkipReasons =
          result.filesSkipped > 0 && Object.keys(priorSkipReasons).length === 0
            ? (result.skipReasons ?? {})
            : priorSkipReasons;
        updatedScore = this.diagnostics.applyFileScan(document.uri, result);
      }

      this.statusBar.updateScore(
        updatedScore,
        {
          filesScanned: effectiveFilesScanned,
          filesSkipped: effectiveFilesSkipped + (isTooLargeSkip ? 1 : 0),
          skipReasons: effectiveSkipReasons,
        },
        this.lastScanMetadata?.ignoredCount ?? result.ignoredCount ?? 0
      );

      const allFindings = this.diagnostics.getAllFindings();
      const folders = getLocalWorkspaceFolders();
      const workspaceName = getWorkspaceDisplayName(folders);

      const priorMode = this.lastScanMetadata?.mode;
      this.hasCompletedScan = true;
      this.lastScanMetadata = {
        workspaceRoot: this.lastScanMetadata?.workspaceRoot || result.workspaceRoot,
        mode: priorMode === 'workspace' ? 'workspace' : 'file',
        targetFile: priorMode === 'workspace' ? undefined : result.targetFile,
        filesScanned: effectiveFilesScanned,
        filesSkipped: effectiveFilesSkipped,
        skipReasons: effectiveSkipReasons,
        ruleCount:
          result.ruleCount || (this.lastScanMetadata?.ruleCount ?? ALL_RULES.length),
        durationMs: result.durationMs,
        scannedAt: result.scannedAt || new Date().toISOString(),
      };

      this.sidebarProvider.updateFromScan(result, {
        workspaceName,
        findings: allFindings,
        score: updatedScore,
        filesScanned: effectiveFilesScanned,
        filesSkipped: effectiveFilesSkipped,
        skipReasons: effectiveSkipReasons,
        durationMs: result.durationMs,
        scannedAt: result.scannedAt,
      });

      const targetLabel = result.targetFile ?? document.fileName;
      if (isTooLargeSkip) {
        const limitKb = Math.round((scanOptions.maxFileSizeBytes ?? MAX_FILE_SIZE_BYTES) / 1024);
        const msg = `Skipped ${targetLabel} (exceeds ${limitKb} KB limit; prior findings retained as stale).`;
        this.logLine(msg);
        if (notify) {
          void vscode.window.showInformationMessage(`ShipSafe: ${msg}`);
        }
        return;
      }
      if (result.filesSkipped > 0) {
        const reasonLabel = isExcludedSkip ? 'excluded by .shipsafeignore' : 'ignored, binary, or >limit';
        const skipScoreLabel =
          effectiveFilesScanned <= 0 && updatedScore.totalFindings === 0
            ? 'Not Assessed'
            : `${updatedScore.score}/100`;
        this.logLine(
          `Skipped ${targetLabel} (${result.durationMs}ms; ${reasonLabel}). Workspace Status: ${skipScoreLabel}.`
        );
        if (notify) {
          void vscode.window.showInformationMessage(
            `ShipSafe: Skipped ${targetLabel} (${reasonLabel}). Status: ${skipScoreLabel}.`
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

  private handleDeletedFiles(uris: readonly vscode.Uri[]): void {
    if (this.disposed || uris.length === 0) {
      return;
    }

    let score = this.diagnostics.getScoreBreakdown();
    for (const uri of uris) {
      const key = toTimerKey(uri);
      this.cancelPendingSaveTimer(uri);
      this.staleTooLargeUris.delete(key);
      this.completedFileScans.delete(key);
      score = this.diagnostics.removeUri(uri);
    }

    this.refreshUiFromDiagnostics(score);
  }

  private handleRenamedFiles(
    files: ReadonlyArray<{ readonly oldUri: vscode.Uri; readonly newUri: vscode.Uri }>
  ): void {
    if (this.disposed || files.length === 0) {
      return;
    }

    this.handleDeletedFiles(files.map((entry) => entry.oldUri));

    for (const entry of files) {
      if (entry.newUri.scheme !== 'file') {
        continue;
      }
      if (typeof vscode.workspace.openTextDocument === 'function') {
        void vscode.workspace.openTextDocument(entry.newUri).then(
          (doc) => this.scanSingleDocument(doc, false),
          () => {
            // Directory rename or unreadable target; ignore cleanly.
          }
        );
      }
    }
  }

  private refreshUiFromDiagnostics(score: ScoreBreakdown): void {
    const folders = getLocalWorkspaceFolders();
    const workspaceName = getWorkspaceDisplayName(folders);
    const coverageSummary = {
      filesScanned: this.lastScanMetadata?.filesScanned ?? 0,
      filesSkipped: this.lastScanMetadata?.filesSkipped ?? 0,
      skipReasons: this.lastScanMetadata?.skipReasons,
    };
    this.statusBar.updateScore(
      score,
      coverageSummary,
      this.lastScanMetadata?.ignoredCount ?? 0
    );
    this.sidebarProvider.updateFromScan(this.buildCurrentScanResult(), {
      workspaceName,
      findings: this.diagnostics.getAllFindings(),
      score,
    });
  }

  private async ignoreFindingOnLine(findingArg?: unknown): Promise<void> {
    if (this.disposed) {
      return;
    }

    const target = this.resolveRegisteredFinding(findingArg);
    if (!target) {
      void vscode.window.showInformationMessage(
        'ShipSafe: Move cursor onto a flagged line to ignore it.'
      );
      return;
    }

    if (!VALID_RULE_ID_RE.test(target.ruleId)) {
      this.logLine('Rejected ignoreFinding request with invalid ruleId.');
      return;
    }

    if (isUnsafeNavigationPath(target.filePath)) {
      this.logLine(`Rejected unsafe ignoreFinding target: ${target.filePath}`);
      return;
    }

    const folders = getLocalWorkspaceFolders();
    const insideWorkspace = folders.some((folder) =>
      isRealPathInsideDirectory(target.filePath, folder.uri.fsPath)
    );
    if (!insideWorkspace) {
      this.logLine(`Rejected out-of-workspace ignoreFinding target: ${target.filePath}`);
      return;
    }

    const ext = path.extname(target.filePath).toLowerCase();
    if (NON_COMMENT_JSON_EXTENSIONS.has(ext)) {
      void vscode.window.showInformationMessage(
        'ShipSafe: Inline ignore comments are not supported in JSON/notebook files. Add the path to .shipsafeignore instead.'
      );
      return;
    }

    if (
      typeof vscode.workspace.openTextDocument !== 'function' ||
      typeof vscode.WorkspaceEdit !== 'function' ||
      typeof vscode.workspace.applyEdit !== 'function'
    ) {
      return;
    }

    const uri = vscode.Uri.file(fs.realpathSync(target.filePath));
    const document = await vscode.workspace.openTextDocument(uri);
    const langId = (document.languageId ?? '').toLowerCase();
    if (langId === 'json' || langId === 'jsonc') {
      void vscode.window.showInformationMessage(
        'ShipSafe: Inline ignore comments are not supported in JSON/notebook files. Add the path to .shipsafeignore instead.'
      );
      return;
    }

    const lineIndex = Math.max(0, Math.min(document.lineCount - 1, target.line - 1));
    const lineObj = document.lineAt(lineIndex);
    const comment = formatIgnoreComment(langId, target.ruleId);

    const edit = new vscode.WorkspaceEdit();
    if (lineObj.text.toLowerCase().includes('shipsafe-ignore')) {
      return;
    }

    if (comment.startsWith('<!--')) {
      const eol = document.eol === vscode.EndOfLine?.CRLF ? '\r\n' : '\n';
      const indent = lineObj.text.match(/^\s*/)?.[0] ?? '';
      const nextLineComment = comment.replace('shipsafe-ignore', 'shipsafe-ignore-next-line');
      edit.insert(uri, new vscode.Position(lineIndex, 0), `${indent}${nextLineComment}${eol}`);
    } else {
      edit.insert(uri, new vscode.Position(lineIndex, lineObj.text.length), ` ${comment}`);
    }

    const applied = await vscode.workspace.applyEdit(edit);
    if (applied) {
      if (typeof document.save === 'function') {
        await document.save();
      }
      await this.scanSingleDocument(document, false);
      this.logLine(`Suppressed [${target.ruleId}] at ${target.relativePath}:${target.line}.`);
      void vscode.window.showInformationMessage(
        `ShipSafe: Ignored [${target.ruleId}] on line ${target.line}.`
      );
    }
  }

  private async openDashboard(): Promise<void> {
    if (this.disposed) {
      return;
    }

    if (typeof vscode.commands.executeCommand === 'function') {
      await vscode.commands.executeCommand('workbench.view.extension.shipsafe');
    }
    this.sidebarProvider.reveal(false);
  }

  private async openFinding(payload: OpenFindingPayload): Promise<void> {
    if (this.disposed) {
      return;
    }

    if (isUnsafeNavigationPath(payload.filePath)) {
      this.logLine(`Rejected unsafe finding navigation target: ${payload.filePath}`);
      return;
    }

    if (payload.findingId.startsWith('locked:')) {
      if (!this.licenseService.isPro()) {
        await this.promptUpgradeToPro('inspect locations for Pro rules');
      }
      return;
    }

    const requestedPath = path.resolve(payload.filePath);
    const knownFinding = this.diagnostics
      .getAllFindings()
      .find((finding) => finding.id === payload.findingId);

    if (knownFinding?.tier === 'pro' && !this.licenseService.isPro()) {
      await this.promptUpgradeToPro(
        `inspect locations for Pro rule [${knownFinding.ruleId}]`
      );
      return;
    }

    if (knownFinding) {
      if (!pathsEqual(knownFinding.filePath, requestedPath)) {
        this.logLine(
          `Rejected mismatched finding navigation target for ${payload.findingId}.`
        );
        return;
      }
    } else {
      const folders = getLocalWorkspaceFolders();
      const insideWorkspace = folders.some((folder) =>
        isRealPathInsideDirectory(requestedPath, folder.uri.fsPath)
      );
      if (!insideWorkspace) {
        this.logLine(
          `Rejected out-of-workspace finding navigation target: ${requestedPath}`
        );
        return;
      }
    }

    const targetPath = knownFinding
      ? path.resolve(knownFinding.filePath)
      : requestedPath;
    const uri = vscode.Uri.file(targetPath);
    if (uri.scheme !== 'file') {
      return;
    }

    const startLine = toZeroBasedCoord(payload.line, 0);
    const startCol = toZeroBasedCoord(payload.column, 0);
    const endLine = Math.max(startLine, toZeroBasedCoord(payload.endLine, startLine));
    const endColRaw = toZeroBasedCoord(payload.endColumn, startCol);
    const endCol =
      endLine === startLine ? Math.max(startCol, endColRaw) : Math.max(0, endColRaw);
    const range = new vscode.Range(startLine, startCol, endLine, endCol);

    if (
      typeof vscode.workspace.openTextDocument !== 'function' ||
      typeof vscode.window.showTextDocument !== 'function'
    ) {
      return;
    }

    const document = await vscode.workspace.openTextDocument(uri);
    const editor = await vscode.window.showTextDocument(document, {
      selection: range,
      preserveFocus: false,
      preview: false,
    });

    if (editor && typeof vscode.Selection === 'function') {
      editor.selection = new vscode.Selection(range.start, range.end);
    }
    if (editor && typeof editor.revealRange === 'function') {
      const revealType = vscode.TextEditorRevealType?.InCenterIfOutsideViewport;
      editor.revealRange(range, revealType);
    }
  }

  private async copyFixPromptById(findingId: string): Promise<void> {
    if (this.disposed) {
      return;
    }

    const target = this.diagnostics
      .getAllFindings()
      .find((finding) => finding.id === findingId);
    if (!target) {
      void vscode.window.showInformationMessage(
        'ShipSafe: Finding is no longer active. Run a workspace scan to refresh.'
      );
      return;
    }

    await this.copyTargetFindingPrompt(target);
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

    await this.copyTargetFindingPrompt(target);
  }

  private async copyTargetFindingPrompt(target: Finding): Promise<void> {
    if (target.tier === 'pro' && !this.licenseService.isPro()) {
      await this.promptUpgradeToPro(
        `copy AI fix prompts for Pro rule [${target.ruleId}]`
      );
      return;
    }

    const safePrompt = redactSecrets(target.fixPrompt);
    await vscode.env.clipboard.writeText(safePrompt);
    this.sidebarProvider.notifyCopied('single', target.id);

    this.logLine(
      `Copied AI fix prompt for [${target.ruleId}] (${target.relativePath}:${target.line}).`
    );
    void vscode.window.showInformationMessage(
      `ShipSafe: Copied AI fix prompt for [${target.ruleId}] (secrets redacted).`
    );
  }

  private async copyAllFixPrompts(): Promise<void> {
    if (this.disposed) {
      return;
    }

    if (!this.licenseService.isPro()) {
      await this.promptUpgradeToPro('copy combined AI fix prompts for all findings');
      return;
    }

    const folders = getLocalWorkspaceFolders();
    if (!this.hasCompletedScan && folders.length > 0) {
      await this.runWorkspaceScan({ notify: false });
    }

    const scanResult = this.buildCurrentScanResult();
    if (scanResult.findings.length === 0) {
      void vscode.window.showInformationMessage(
        scanResult.filesScanned <= 0
          ? 'ShipSafe: No security findings to copy — 0 eligible files scanned (not assessed).'
          : 'ShipSafe: No security findings to copy — your workspace is clean.'
      );
      return;
    }

    const masterPrompt = redactSecrets(buildMasterFixPrompt(scanResult));
    await vscode.env.clipboard.writeText(masterPrompt);
    this.sidebarProvider.notifyCopied('all');

    const count = scanResult.findings.length;
    const noun = count === 1 ? 'finding' : 'findings';
    this.logLine(
      `Copied combined AI fix prompt covering ${count} ${noun} (secrets redacted).`
    );
    void vscode.window.showInformationMessage(
      `ShipSafe: Copied AI fix prompts for all ${count} ${noun} (secrets redacted).`
    );
  }

  private async exportReport(): Promise<void> {
    if (this.disposed) {
      return;
    }

    if (!this.licenseService.isPro()) {
      await this.promptUpgradeToPro('export Markdown security reports');
      return;
    }

    const folders = getLocalWorkspaceFolders();
    if (!this.hasCompletedScan && folders.length > 0) {
      await this.runWorkspaceScan({ notify: false });
    }

    const scanResult = this.buildCurrentScanResult();
    const markdown = redactSecrets(buildMarkdownReport(scanResult));

    if (
      folders.length > 0 &&
      typeof vscode.window.showSaveDialog === 'function' &&
      vscode.workspace.fs &&
      typeof vscode.workspace.fs.writeFile === 'function'
    ) {
      const defaultUri =
        typeof vscode.Uri.joinPath === 'function'
          ? vscode.Uri.joinPath(folders[0].uri, 'SHIPSAFE-REPORT.md')
          : vscode.Uri.file(path.join(folders[0].uri.fsPath, 'SHIPSAFE-REPORT.md'));

      const targetUri = await vscode.window.showSaveDialog({
        defaultUri,
        filters: { Markdown: ['md'] },
        saveLabel: 'Export Security Report',
      });

      if (!targetUri) {
        return;
      }

      await vscode.workspace.fs.writeFile(targetUri, Buffer.from(markdown, 'utf8'));

      if (
        typeof vscode.workspace.openTextDocument === 'function' &&
        typeof vscode.window.showTextDocument === 'function'
      ) {
        const document = await vscode.workspace.openTextDocument(targetUri);
        await vscode.window.showTextDocument(document, { preview: false });
      }

      this.logLine(`Exported Markdown security report to ${targetUri.fsPath}.`);
      void vscode.window.showInformationMessage(
        `ShipSafe: Exported Markdown security report to ${path.basename(targetUri.fsPath)}.`
      );
      return;
    }

    if (
      typeof vscode.workspace.openTextDocument === 'function' &&
      typeof vscode.window.showTextDocument === 'function'
    ) {
      const document = await vscode.workspace.openTextDocument({
        language: 'markdown',
        content: markdown,
      });
      await vscode.window.showTextDocument(document, { preview: false });
      this.logLine('Opened untitled Markdown security report.');
      void vscode.window.showInformationMessage(
        'ShipSafe: Opened Markdown security report.'
      );
    }
  }

  private async activateLicense(): Promise<void> {
    if (this.disposed) {
      return;
    }

    if (typeof vscode.window.showInputBox !== 'function') {
      void vscode.window.showInformationMessage(
        'ShipSafe: License key entry is unavailable in this host environment.'
      );
      return;
    }

    const rawKey = await vscode.window.showInputBox({
      title: 'ShipSafe Pro — Activate License Key',
      prompt: 'Enter your ShipSafe Pro license key',
      placeHolder: 'XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX',
      password: true,
      ignoreFocusOut: true,
      validateInput: (value) =>
        value.trim().length === 0 ? 'Enter a valid ShipSafe Pro license key.' : undefined,
    });

    if (this.disposed || rawKey === undefined) {
      return;
    }

    const result = await this.licenseService.activateLicenseKey(rawKey);
    if (this.disposed) {
      return;
    }

    if (result.success) {
      this.sidebarProvider.setEntitlement(result.entitlement);
      this.logLine(
        `Activated ShipSafe Pro license (${result.entitlement.licenseKeyMasked ?? 'active'}).`
      );
      void vscode.window.showInformationMessage(`ShipSafe: ${result.message}`);
    } else {
      this.logLine(`License activation rejected: ${result.message}`);
      void vscode.window.showErrorMessage(`ShipSafe: ${result.message}`);
    }
  }

  private async deactivateLicense(): Promise<void> {
    if (this.disposed) {
      return;
    }

    if (this.licenseService.getEntitlement().plan !== 'pro') {
      void vscode.window.showInformationMessage(
        'ShipSafe: No active Pro license to deactivate.'
      );
      return;
    }

    await this.licenseService.deactivateLicense();
    if (this.disposed) {
      return;
    }

    this.logLine('Deactivated ShipSafe Pro license. Switched to Free plan.');
    void vscode.window.showInformationMessage(
      'ShipSafe: Pro license deactivated. Switched to Free plan.'
    );
  }

  private async upgradeToPro(): Promise<void> {
    if (this.disposed) {
      return;
    }

    await this.promptUpgradeToPro(
      'unlock all 24 security rules, AI fix prompts, Markdown reports, and the Git pre-commit guard'
    );
  }

  private async promptUpgradeToPro(featureDescription: string): Promise<void> {
    if (this.disposed) {
      return;
    }

    const getProLabel = `Get Pro — ${PRO_PRICE_LABEL}`;
    const enterKeyLabel = 'Enter License Key';

    if (typeof vscode.window.showInformationMessage === 'function') {
      const selected = await vscode.window.showInformationMessage(
        `ShipSafe Pro (${PRO_PRICE_LABEL}) is required to ${featureDescription}.`,
        getProLabel,
        enterKeyLabel
      );

      if (this.disposed) {
        return;
      }

      if (selected === enterKeyLabel) {
        await this.activateLicense();
        return;
      }

      if (selected === getProLabel) {
        await this.openCheckoutUrl();
      }
      return;
    }

    await this.openCheckoutUrl();
  }

  private async openCheckoutUrl(): Promise<void> {
    if (
      vscode.env &&
      typeof vscode.env.openExternal === 'function' &&
      typeof vscode.Uri?.parse === 'function'
    ) {
      await vscode.env.openExternal(vscode.Uri.parse(DODO_CHECKOUT_URL));
    }
  }

  private async installPreCommitHookCommand(): Promise<void> {
    if (this.disposed) {
      return;
    }

    if (!this.licenseService.isPro()) {
      await this.promptUpgradeToPro('install the local Git Pre-Commit Security Guard');
      return;
    }

    const folders = getLocalWorkspaceFolders();
    if (folders.length === 0) {
      void vscode.window.showInformationMessage(
        'ShipSafe: Open a local Git workspace folder to install the pre-commit security guard.'
      );
      return;
    }

    const results = await Promise.all(
      folders.map((folder) => installPreCommitHook(folder.uri.fsPath))
    );
    if (this.disposed) {
      return;
    }

    const installedResults = results.filter((entry) => entry.installed);
    if (installedResults.length > 0) {
      for (const entry of installedResults) {
        this.logLine(entry.message);
      }
      const message =
        installedResults.length === 1 && folders.length === 1
          ? `ShipSafe: ${installedResults[0].message}`
          : `ShipSafe: Installed pre-commit security guard in ${installedResults.length} of ${folders.length} workspace folder(s).`;
      void vscode.window.showInformationMessage(message);
      return;
    }

    const firstFailure = results[0];
    this.logLine(firstFailure.message);
    if (firstFailure.reason === 'io-error') {
      void vscode.window.showErrorMessage(`ShipSafe: ${firstFailure.message}`);
    } else {
      void vscode.window.showInformationMessage(`ShipSafe: ${firstFailure.message}`);
    }
  }

  private buildCurrentScanResult(): ScanResult {
    const folders = getLocalWorkspaceFolders();
    const findings = this.diagnostics.getAllFindings();
    const score = this.diagnostics.getScoreBreakdown();
    const workspaceRoot =
      this.lastScanMetadata?.workspaceRoot || folders[0]?.uri.fsPath || '';
    const mode = this.lastScanMetadata?.mode ?? 'workspace';
    return {
      workspaceRoot,
      mode,
      ...(mode === 'file' && this.lastScanMetadata?.targetFile
        ? { targetFile: this.lastScanMetadata.targetFile }
        : {}),
      scannedAt: this.lastScanMetadata?.scannedAt || new Date().toISOString(),
      durationMs: this.lastScanMetadata?.durationMs ?? 0,
      filesScanned: this.lastScanMetadata?.filesScanned ?? 0,
      filesSkipped: this.lastScanMetadata?.filesSkipped ?? 0,
      ...(this.lastScanMetadata?.skipReasons
        ? { skipReasons: this.lastScanMetadata.skipReasons }
        : {}),
      ...(this.lastScanMetadata?.ignoredCount
        ? { ignoredCount: this.lastScanMetadata.ignoredCount }
        : {}),
      ruleCount: this.lastScanMetadata?.ruleCount || ALL_RULES.length,
      findings,
      score,
    };
  }

  private resolveRegisteredFinding(findingArg?: unknown): Finding | undefined {
    const allFindings = this.diagnostics.getAllFindings();
    if (typeof findingArg === 'string' && findingArg.length > 0) {
      return allFindings.find((finding) => finding.id === findingArg);
    }

    if (isFindingLike(findingArg)) {
      return allFindings.find((finding) => finding.id === findingArg.id);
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

    return allFindings[0];
  }

  private resolveTargetFinding(findingArg?: unknown): Finding | undefined {
    if (typeof findingArg === 'string' && findingArg.length > 0) {
      return this.diagnostics
        .getAllFindings()
        .find((finding) => finding.id === findingArg);
    }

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
    this.staleTooLargeUris.clear();

    for (let i = this.disposables.length - 1; i >= 0; i--) {
      this.disposables[i].dispose();
    }
    this.disposables.length = 0;
  }
}

let activeController: ShipSafeExtensionController | undefined;

/**
 * Activate the ShipSafe VS Code extension: register diagnostics, quick fixes,
 * status bar, sidebar Webview dashboard, commands, debounced save scanning,
 * and run an initial workspace scan.
 */
export function activate(context: vscode.ExtensionContext): void {
  activeController?.dispose();
  const extensionUri = context?.extensionUri ?? vscode.Uri.file(__dirname);
  const controller = new ShipSafeExtensionController(extensionUri, context?.secrets);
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
