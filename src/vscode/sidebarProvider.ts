import * as path from 'node:path';
import * as vscode from 'vscode';
import { redactSecrets } from '../prompts/fixPromptBuilder';
import type { Finding, ScanResult, ScoreBreakdown } from '../types';
import type {
  SidebarDashboardState,
  SidebarFindingItem,
  SidebarToWebviewMessage,
  WebviewToSidebarMessage,
} from './sidebarTypes';
import { buildSidebarWebviewHtml, generateNonce } from './webviewHtml';

/** Registered VS Code view ID for the ShipSafe sidebar dashboard. */
export const SHIPSAFE_SIDEBAR_VIEW_ID = 'shipsafe.dashboard';

/** Payload forwarded when the user clicks a finding location in the sidebar. */
export interface OpenFindingPayload {
  readonly findingId: string;
  readonly filePath: string;
  readonly line: number;
  readonly column: number;
  readonly endLine?: number;
  readonly endColumn?: number;
}

/** Host callbacks invoked by {@link ShipSafeSidebarProvider} for Webview actions. */
export interface ShipSafeSidebarHandlers {
  readonly onScanWorkspace: () => Promise<void> | void;
  readonly onOpenFinding: (payload: OpenFindingPayload) => Promise<void> | void;
  readonly onCopyFixPrompt: (findingId: string) => Promise<void> | void;
  readonly onCopyAllFixPrompts: () => Promise<void> | void;
  readonly onExportReport: () => Promise<void> | void;
  readonly onHandlerError?: (action: string, error: unknown) => void;
}

/** Optional metadata overrides when syncing the sidebar from a scan result. */
export interface SidebarScanUpdateOptions {
  readonly workspaceName?: string;
  readonly findings?: readonly Finding[];
  readonly score?: ScoreBreakdown;
  readonly filesScanned?: number;
  readonly durationMs?: number;
  readonly scannedAt?: string;
}

/** Metadata overrides when transitioning the sidebar into scanning state. */
export interface SidebarScanningMeta {
  readonly workspaceName?: string;
  readonly filesScanned?: number;
  readonly durationMs?: number;
}

const INITIAL_SCORE: ScoreBreakdown = {
  score: 100,
  criticalCount: 0,
  highCount: 0,
  mediumCount: 0,
  totalFindings: 0,
  penaltyPoints: 0,
};

function createInitialState(): SidebarDashboardState {
  return {
    status: 'idle',
    filesScanned: 0,
    durationMs: 0,
    score: { ...INITIAL_SCORE },
    findings: [],
  };
}

function isFiniteNumber(value: unknown): value is number {
  return typeof value === 'number' && Number.isFinite(value);
}

function isNonEmptyString(value: unknown): value is string {
  return typeof value === 'string' && value.length > 0;
}

/**
 * Runtime type guard validating messages posted from the sidebar Webview.
 */
export function isWebviewMessage(value: unknown): value is WebviewToSidebarMessage {
  if (!value || typeof value !== 'object') {
    return false;
  }

  const candidate = value as Record<string, unknown>;
  switch (candidate.type) {
    case 'ready':
    case 'scanWorkspace':
    case 'copyAllFixPrompts':
    case 'exportReport':
      return true;
    case 'copyFixPrompt':
      return isNonEmptyString(candidate.findingId);
    case 'openFinding':
      return (
        isNonEmptyString(candidate.findingId) &&
        isNonEmptyString(candidate.filePath) &&
        isFiniteNumber(candidate.line) &&
        isFiniteNumber(candidate.column) &&
        (candidate.endLine === undefined || isFiniteNumber(candidate.endLine)) &&
        (candidate.endColumn === undefined || isFiniteNumber(candidate.endColumn))
      );
    default:
      return false;
  }
}

/**
 * Convert a full scanner {@link Finding} into a lightweight, secret-redacted
 * {@link SidebarFindingItem} suitable for Webview rendering.
 */
export function toSidebarFindingItem(finding: Finding): SidebarFindingItem {
  return {
    id: finding.id,
    ruleId: finding.ruleId,
    title: finding.title,
    severity: finding.severity,
    category: finding.category,
    tier: finding.tier,
    filePath: finding.filePath,
    relativePath: finding.relativePath,
    line: finding.line,
    column: finding.column,
    endLine: finding.endLine,
    endColumn: finding.endColumn,
    snippet: redactSecrets(finding.snippet),
    message: redactSecrets(finding.message),
    explanation: redactSecrets(finding.explanation),
  };
}

/**
 * Provides and synchronizes the ShipSafe Launch Readiness Webview in the VS Code Activity Bar.
 */
export class ShipSafeSidebarProvider
  implements vscode.WebviewViewProvider, vscode.Disposable
{
  static readonly viewType = SHIPSAFE_SIDEBAR_VIEW_ID;

  private view: vscode.WebviewView | undefined;
  private viewDisposables: vscode.Disposable[] = [];
  private latestState: SidebarDashboardState = createInitialState();
  private disposed = false;

  constructor(
    private readonly extensionUri: vscode.Uri,
    private readonly handlers: ShipSafeSidebarHandlers
  ) {}

  /**
   * Initialize the sidebar Webview, apply strict CSP + nonce HTML, and wire message handlers.
   */
  resolveWebviewView(
    webviewView: vscode.WebviewView,
    _context: vscode.WebviewViewResolveContext,
    _token: vscode.CancellationToken
  ): void {
    if (this.disposed) {
      return;
    }

    this.disposeViewListeners();
    this.view = webviewView;

    const mediaRoot =
      typeof vscode.Uri.joinPath === 'function'
        ? vscode.Uri.joinPath(this.extensionUri, 'media')
        : vscode.Uri.file(path.join(this.extensionUri.fsPath, 'media'));

    webviewView.webview.options = {
      enableScripts: true,
      localResourceRoots: [mediaRoot],
    };

    const nonce = generateNonce();
    webviewView.webview.html = buildSidebarWebviewHtml(webviewView.webview, nonce);

    this.viewDisposables.push(
      webviewView.webview.onDidReceiveMessage((rawMessage: unknown) => {
        this.handleWebviewMessage(rawMessage);
      }),
      webviewView.onDidDispose(() => {
        if (this.view === webviewView) {
          this.view = undefined;
        }
        this.disposeViewListeners();
      })
    );

    this.postState();
  }

  /**
   * Replace the stored dashboard state and synchronize it to the attached Webview.
   */
  setState(state: SidebarDashboardState): void {
    this.latestState = state;
    this.postState();
  }

  /**
   * Post the provided state (or the latest cached state) to the attached Webview.
   */
  postState(state?: SidebarDashboardState): void {
    if (state !== undefined) {
      this.latestState = state;
    }
    this.postMessage({ type: 'state', payload: this.latestState });
  }

  /**
   * Reset the sidebar to its idle state while optionally retaining the workspace name.
   */
  setIdle(workspaceName?: string): void {
    this.setState({
      ...createInitialState(),
      workspaceName: workspaceName ?? this.latestState.workspaceName,
    });
  }

  /**
   * Transition the sidebar into `'scanning'` while preserving prior findings, score,
   * and timestamp so rescans keep context cleanly.
   */
  setScanning(meta?: SidebarScanningMeta): void {
    this.setState({
      ...this.latestState,
      status: 'scanning',
      errorMessage: undefined,
      workspaceName: meta?.workspaceName ?? this.latestState.workspaceName,
      filesScanned: meta?.filesScanned ?? this.latestState.filesScanned,
      durationMs: meta?.durationMs ?? this.latestState.durationMs,
    });
  }

  /**
   * Transition the sidebar into `'error'` with a redacted diagnostic message.
   */
  setError(message: string, workspaceName?: string): void {
    this.setState({
      ...this.latestState,
      status: 'error',
      errorMessage: redactSecrets(message),
      workspaceName: workspaceName ?? this.latestState.workspaceName,
    });
  }

  /**
   * Synchronize the sidebar view model from a completed workspace or single-file scan.
   */
  updateFromScan(
    result: ScanResult,
    optionsOrWorkspaceName?: string | SidebarScanUpdateOptions
  ): void {
    const options: SidebarScanUpdateOptions =
      typeof optionsOrWorkspaceName === 'string'
        ? { workspaceName: optionsOrWorkspaceName }
        : (optionsOrWorkspaceName ?? {});

    const fallbackWorkspaceName = result.workspaceRoot
      ? path.basename(result.workspaceRoot) || result.workspaceRoot
      : undefined;

    const findingsSource = options.findings ?? result.findings;
    const score = options.score ?? result.score;

    this.setState({
      status: 'ready',
      errorMessage: undefined,
      workspaceName:
        options.workspaceName ??
        this.latestState.workspaceName ??
        fallbackWorkspaceName,
      filesScanned: options.filesScanned ?? result.filesScanned,
      durationMs: options.durationMs ?? result.durationMs,
      scannedAt: options.scannedAt ?? result.scannedAt,
      score: { ...score },
      findings: findingsSource.map(toSidebarFindingItem),
    });
  }

  /**
   * Notify the Webview that a single or bulk AI fix prompt was copied to the clipboard.
   */
  notifyCopied(scope: 'single' | 'all', findingId?: string): void {
    this.postMessage({ type: 'copied', scope, findingId });
  }

  /**
   * Reveal the attached Webview if it has already been resolved by VS Code.
   */
  reveal(preserveFocus = false): boolean {
    if (!this.view) {
      return false;
    }
    this.view.show?.(preserveFocus);
    return true;
  }

  /**
   * Return the latest dashboard view model held by the provider.
   */
  getLatestState(): SidebarDashboardState {
    return this.latestState;
  }

  /**
   * Dispose active Webview listeners and detach from the view.
   */
  dispose(): void {
    if (this.disposed) {
      return;
    }
    this.disposed = true;
    this.view = undefined;
    this.disposeViewListeners();
  }

  private handleWebviewMessage(rawMessage: unknown): void {
    if (this.disposed || !isWebviewMessage(rawMessage)) {
      return;
    }

    switch (rawMessage.type) {
      case 'ready':
        this.postState();
        break;
      case 'scanWorkspace':
        this.invokeHandler('scanWorkspace', () => this.handlers.onScanWorkspace());
        break;
      case 'openFinding':
        this.invokeHandler('openFinding', () =>
          this.handlers.onOpenFinding({
            findingId: rawMessage.findingId,
            filePath: rawMessage.filePath,
            line: rawMessage.line,
            column: rawMessage.column,
            endLine: rawMessage.endLine,
            endColumn: rawMessage.endColumn,
          })
        );
        break;
      case 'copyFixPrompt':
        this.invokeHandler('copyFixPrompt', () =>
          this.handlers.onCopyFixPrompt(rawMessage.findingId)
        );
        break;
      case 'copyAllFixPrompts':
        this.invokeHandler('copyAllFixPrompts', () =>
          this.handlers.onCopyAllFixPrompts()
        );
        break;
      case 'exportReport':
        this.invokeHandler('exportReport', () => this.handlers.onExportReport());
        break;
    }
  }

  private invokeHandler(action: string, callback: () => Promise<void> | void): void {
    try {
      void Promise.resolve(callback()).catch((err: unknown) => {
        this.handlers.onHandlerError?.(action, err);
      });
    } catch (err: unknown) {
      this.handlers.onHandlerError?.(action, err);
    }
  }

  private postMessage(message: SidebarToWebviewMessage): void {
    if (this.disposed || !this.view) {
      return;
    }
    try {
      void Promise.resolve(this.view.webview.postMessage(message)).catch(() => {
        // Ignore delivery failures when the Webview is closing or disposed.
      });
    } catch {
      // Ignore synchronous delivery failures from disposed Webviews.
    }
  }

  private disposeViewListeners(): void {
    for (let i = this.viewDisposables.length - 1; i >= 0; i--) {
      this.viewDisposables[i].dispose();
    }
    this.viewDisposables = [];
  }
}
