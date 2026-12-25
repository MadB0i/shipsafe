import * as path from 'node:path';
import * as fsSync from 'node:fs';
import Module from 'node:module';

export class MockPosition {
  constructor(
    public readonly line: number,
    public readonly character: number
  ) {}

  isEqual(other: MockPosition): boolean {
    return this.line === other.line && this.character === other.character;
  }
}

export class MockRange {
  public readonly start: MockPosition;
  public readonly end: MockPosition;

  constructor(
    startLineOrPos: number | MockPosition,
    startCharOrPos: number | MockPosition,
    endLine?: number,
    endChar?: number
  ) {
    if (typeof startLineOrPos === 'number' && typeof startCharOrPos === 'number') {
      const sLine = startLineOrPos;
      const sChar = startCharOrPos;
      const eLine = endLine ?? sLine;
      const eChar = endChar ?? sChar;
      if (eLine < sLine || (eLine === sLine && eChar < sChar)) {
        this.start = new MockPosition(eLine, eChar);
        this.end = new MockPosition(sLine, sChar);
      } else {
        this.start = new MockPosition(sLine, sChar);
        this.end = new MockPosition(eLine, eChar);
      }
    } else {
      const start = startLineOrPos as MockPosition;
      const end = startCharOrPos as MockPosition;
      this.start = start;
      this.end = end;
    }
  }

  isEqual(other: MockRange): boolean {
    return this.start.isEqual(other.start) && this.end.isEqual(other.end);
  }

  contains(posOrRange: MockPosition | MockRange): boolean {
    if (posOrRange instanceof MockRange) {
      return this.contains(posOrRange.start) && this.contains(posOrRange.end);
    }
    const pos = posOrRange;
    if (pos.line < this.start.line || pos.line > this.end.line) {
      return false;
    }
    if (pos.line === this.start.line && pos.character < this.start.character) {
      return false;
    }
    if (pos.line === this.end.line && pos.character > this.end.character) {
      return false;
    }
    return true;
  }
}

export enum MockDiagnosticSeverity {
  Error = 0,
  Warning = 1,
  Information = 2,
  Hint = 3,
}

export class MockDiagnostic {
  source?: string;
  code?: string | number | { value: string | number; target: MockUri };

  constructor(
    public range: MockRange,
    public message: string,
    public severity: MockDiagnosticSeverity = MockDiagnosticSeverity.Error
  ) {}
}

export class MockCodeActionKind {
  static readonly Empty = new MockCodeActionKind('');
  static readonly QuickFix = new MockCodeActionKind('quickfix');

  constructor(public readonly value: string) {}

  contains(other: MockCodeActionKind): boolean {
    return (
      this.value === other.value ||
      this.value === '' ||
      other.value.startsWith(`${this.value}.`)
    );
  }
}

export class MockCodeAction {
  diagnostics?: MockDiagnostic[];
  command?: { command: string; title: string; arguments?: unknown[] };
  isPreferred?: boolean;

  constructor(
    public title: string,
    public kind?: MockCodeActionKind
  ) {}
}

export class MockThemeColor {
  constructor(public readonly id: string) {}
}

export class MockMarkdownString {
  isTrusted?: boolean | { readonly enabledCommands: readonly string[] };
  constructor(public value = '') {}
}

export class MockWorkspaceEdit {
  readonly inserts: Array<{ uri: MockUri; position: MockPosition; text: string }> = [];
  insert(uri: MockUri, position: MockPosition, text: string): void {
    this.inserts.push({ uri, position, text });
  }
}

export const MockEndOfLine = {
  LF: 1,
  CRLF: 2,
} as const;

export class MockHover {
  constructor(
    public readonly contents: MockMarkdownString | string,
    public readonly range?: MockRange
  ) {}
}

export class MockUri {
  static file(filePath: string): MockUri {
    const resolved = path.resolve(filePath);
    const posix = resolved.replace(/\\/g, '/');
    const withLeadingSlash = posix.startsWith('/') ? posix : `/${posix}`;
    const encoded = withLeadingSlash.replace(/^\/([A-Za-z]):/, (_m, drive: string) => `/${drive.toLowerCase()}%3A`);
    return new MockUri('file', resolved, `file://${encoded}`);
  }

  static joinPath(base: MockUri, ...pathSegments: string[]): MockUri {
    return MockUri.file(path.join(base.fsPath, ...pathSegments));
  }

  static parse(value: string): MockUri {
    if (value.startsWith('file://')) {
      try {
        const parsed = new URL(value);
        const rawPath = decodeURIComponent(parsed.pathname).replace(/^\/([A-Za-z]:)/, '$1');
        return new MockUri('file', path.resolve(rawPath), value);
      } catch {
        return new MockUri('file', value, value);
      }
    }
    const colonIdx = value.indexOf(':');
    const scheme = colonIdx > 0 ? value.slice(0, colonIdx) : 'https';
    return new MockUri(scheme, value, value);
  }

  private constructor(
    public readonly scheme: string,
    public readonly fsPath: string,
    private readonly raw: string
  ) {}

  toString(): string {
    return this.raw;
  }
}

export interface MockDiagnosticCollection {
  readonly name: string;
  readonly entries: Map<string, readonly MockDiagnostic[]>;
  disposed: boolean;
  set(
    uriOrEntries:
      | MockUri
      | ReadonlyArray<readonly [MockUri, readonly MockDiagnostic[] | undefined]>,
    diagnostics?: readonly MockDiagnostic[]
  ): void;
  delete(uri: MockUri): void;
  clear(): void;
  get(uri: MockUri): readonly MockDiagnostic[] | undefined;
  dispose(): void;
}

export interface MockStatusBarItem {
  readonly id: string;
  readonly alignment: number;
  readonly priority: number | undefined;
  name: string | undefined;
  text: string;
  tooltip: string | MockMarkdownString | undefined;
  color: string | MockThemeColor | undefined;
  backgroundColor: MockThemeColor | undefined;
  command: string | undefined;
  accessibilityInformation: { label: string; role?: string } | undefined;
  shown: boolean;
  disposed: boolean;
  show(): void;
  hide(): void;
  dispose(): void;
}

export interface MockOutputChannel {
  readonly name: string;
  readonly lines: string[];
  shown: boolean;
  disposed: boolean;
  append(value: string): void;
  appendLine(value: string): void;
  clear(): void;
  show(preserveFocus?: boolean): void;
  dispose(): void;
}

export interface MockWorkspaceFolder {
  uri: MockUri;
  name: string;
  index: number;
}

export interface MockTextDocument {
  uri: MockUri;
  fileName: string;
}

export class MockSelection extends MockRange {
  public readonly anchor: MockPosition;
  public readonly active: MockPosition;

  constructor(
    anchorOrLine: MockPosition | number,
    activeOrChar: MockPosition | number,
    activeLine?: number,
    activeChar?: number
  ) {
    if (typeof anchorOrLine === 'number' && typeof activeOrChar === 'number') {
      const anchor = new MockPosition(anchorOrLine, activeOrChar);
      const active = new MockPosition(activeLine ?? anchorOrLine, activeChar ?? activeOrChar);
      super(anchor, active);
      this.anchor = anchor;
      this.active = active;
    } else {
      const anchor = anchorOrLine as MockPosition;
      const active = activeOrChar as MockPosition;
      super(anchor, active);
      this.anchor = anchor;
      this.active = active;
    }
  }
}

export const MockTextEditorRevealType = {
  Default: 0,
  InCenter: 1,
  InCenterIfOutsideViewport: 2,
  AtTop: 3,
} as const;

export interface MockTextEditor {
  document: MockTextDocument;
  selection: { active: MockPosition; start?: MockPosition; end?: MockPosition };
  revealedRanges?: Array<{ range: MockRange; revealType?: number }>;
  revealRange?: (range: MockRange, revealType?: number) => void;
}

export interface MockWebview {
  readonly cspSource: string;
  options: { enableScripts?: boolean; localResourceRoots?: readonly MockUri[] };
  html: string;
  readonly postedMessages: unknown[];
  postMessage(message: unknown): Promise<boolean>;
  onDidReceiveMessage: (listener: Listener<unknown>) => { dispose(): void };
  fireMessage(message: unknown): void;
  asWebviewUri(uri: MockUri): MockUri;
}

export interface MockWebviewView {
  readonly viewType: string;
  readonly webview: MockWebview;
  title?: string;
  description?: string;
  visible: boolean;
  disposed: boolean;
  readonly showCalls: Array<{ preserveFocus?: boolean }>;
  show(preserveFocus?: boolean): void;
  onDidDispose: (listener: Listener<void>) => { dispose(): void };
  fireDispose(): void;
}

export interface MockWebviewViewProviderRegistration {
  readonly viewId: string;
  readonly provider: {
    resolveWebviewView(
      webviewView: MockWebviewView,
      context: unknown,
      token: unknown
    ): void | Promise<void>;
  };
  readonly options?: { webviewOptions?: { retainContextWhenHidden?: boolean } };
  disposed: boolean;
}

type Listener<T> = (event: T) => void;

class MockEmitter<T> {
  private readonly listeners = new Set<Listener<T>>();

  event = (listener: Listener<T>): { dispose(): void } => {
    this.listeners.add(listener);
    return {
      dispose: () => {
        this.listeners.delete(listener);
      },
    };
  };

  fire(value: T): void {
    for (const listener of Array.from(this.listeners)) {
      listener(value);
    }
  }

  clear(): void {
    this.listeners.clear();
  }
}

export interface MockSecretStorage {
  readonly backingMap: Map<string, string>;
  get(key: string): Promise<string | undefined>;
  store(key: string, value: string): Promise<void>;
  delete(key: string): Promise<void>;
  keys(): Promise<string[]>;
  onDidChange: (listener: Listener<{ key: string }>) => { dispose(): void };
}

export function createMockSecretStorage(
  initial?: Record<string, string>
): MockSecretStorage {
  const backingMap = new Map<string, string>(Object.entries(initial ?? {}));
  const changeEmitter = new MockEmitter<{ key: string }>();

  return {
    backingMap,
    async get(key: string): Promise<string | undefined> {
      return backingMap.get(key);
    },
    async store(key: string, value: string): Promise<void> {
      backingMap.set(key, value);
      changeEmitter.fire({ key });
    },
    async delete(key: string): Promise<void> {
      backingMap.delete(key);
      changeEmitter.fire({ key });
    },
    async keys(): Promise<string[]> {
      return [...backingMap.keys()];
    },
    onDidChange: changeEmitter.event,
  };
}

export interface MockVscodeState {
  workspaceFolders: MockWorkspaceFolder[];
  activeTextEditor: MockTextEditor | undefined;
  scanOnSave: boolean;
  clipboardText: string;
  openedExternalUrls: string[];
  secrets: MockSecretStorage;
  inputBoxValue: string | undefined;
  inputBoxResponder:
    | ((options?: unknown) => string | undefined | Promise<string | undefined>)
    | undefined;
  inputBoxCalls: unknown[];
  infoMessageSelection: string | undefined;
  infoMessageResponder:
    | ((message: string, items: string[]) => string | undefined | Promise<string | undefined>)
    | undefined;
  infoMessageCalls: Array<{ message: string; items: string[] }>;
  quickPickSelection: unknown;
  quickPickCalls: Array<{ items: readonly unknown[]; options?: unknown }>;
  saveDialogTarget: MockUri | undefined;
  saveDialogCalls: unknown[];
  writtenFiles: Array<{ uri: MockUri; content: string }>;
  appliedEdits: MockWorkspaceEdit[];
  openedDocuments: unknown[];
  shownDocuments: unknown[];
  shownEditors: MockTextEditor[];
  infoMessages: string[];
  errorMessages: string[];
  commands: Map<string, (...args: unknown[]) => unknown>;
  executedCommands: Array<{ command: string; args: unknown[] }>;
  diagnosticCollections: MockDiagnosticCollection[];
  statusBarItems: MockStatusBarItem[];
  outputChannels: MockOutputChannel[];
  codeActionRegistrations: Array<{ selector: unknown; provider: unknown; metadata: unknown }>;
  webviewViewProviders: MockWebviewViewProviderRegistration[];
  webviewViews: MockWebviewView[];
  saveEmitter: MockEmitter<MockTextDocument>;
  closeEmitter: MockEmitter<MockTextDocument>;
}

const state: MockVscodeState = {
  workspaceFolders: [],
  activeTextEditor: undefined,
  scanOnSave: true,
  clipboardText: '',
  openedExternalUrls: [],
  secrets: createMockSecretStorage(),
  inputBoxValue: undefined,
  inputBoxResponder: undefined,
  inputBoxCalls: [],
  infoMessageSelection: undefined,
  infoMessageResponder: undefined,
  infoMessageCalls: [],
  quickPickSelection: undefined,
  quickPickCalls: [],
  saveDialogTarget: undefined,
  saveDialogCalls: [],
  writtenFiles: [],
  appliedEdits: [],
  openedDocuments: [],
  shownDocuments: [],
  shownEditors: [],
  infoMessages: [],
  errorMessages: [],
  commands: new Map(),
  executedCommands: [],
  diagnosticCollections: [],
  statusBarItems: [],
  outputChannels: [],
  codeActionRegistrations: [],
  webviewViewProviders: [],
  webviewViews: [],
  saveEmitter: new MockEmitter<MockTextDocument>(),
  closeEmitter: new MockEmitter<MockTextDocument>(),
};

export function resetMockVscode(): MockVscodeState {
  state.workspaceFolders = [];
  state.activeTextEditor = undefined;
  state.scanOnSave = true;
  state.clipboardText = '';
  state.openedExternalUrls.length = 0;
  state.secrets = createMockSecretStorage();
  state.inputBoxValue = undefined;
  state.inputBoxResponder = undefined;
  state.inputBoxCalls.length = 0;
  state.infoMessageSelection = undefined;
  state.infoMessageResponder = undefined;
  state.infoMessageCalls.length = 0;
  state.quickPickSelection = undefined;
  state.quickPickCalls.length = 0;
  state.saveDialogTarget = undefined;
  state.saveDialogCalls.length = 0;
  state.writtenFiles.length = 0;
  state.appliedEdits.length = 0;
  state.openedDocuments.length = 0;
  state.shownDocuments.length = 0;
  state.shownEditors.length = 0;
  state.infoMessages.length = 0;
  state.errorMessages.length = 0;
  state.commands.clear();
  state.executedCommands.length = 0;
  state.diagnosticCollections.length = 0;
  state.statusBarItems.length = 0;
  state.outputChannels.length = 0;
  state.codeActionRegistrations.length = 0;
  state.webviewViewProviders.length = 0;
  state.webviewViews.length = 0;
  state.saveEmitter.clear();
  state.closeEmitter.clear();
  return state;
}

export function getMockVscodeState(): MockVscodeState {
  return state;
}

export function createMockWebviewView(
  viewType = 'shipsafe.dashboard',
  cspSource = 'vscode-webview://shipsafe-test-csp'
): MockWebviewView {
  const receiveEmitter = new MockEmitter<unknown>();
  const disposeEmitter = new MockEmitter<void>();
  const postedMessages: unknown[] = [];

  const webview: MockWebview = {
    cspSource,
    options: {},
    html: '',
    postedMessages,
    async postMessage(message: unknown): Promise<boolean> {
      postedMessages.push(message);
      return true;
    },
    onDidReceiveMessage: receiveEmitter.event,
    fireMessage(message: unknown): void {
      receiveEmitter.fire(message);
    },
    asWebviewUri(uri: MockUri): MockUri {
      return uri;
    },
  };

  const view: MockWebviewView = {
    viewType,
    webview,
    visible: true,
    disposed: false,
    showCalls: [],
    show(preserveFocus?: boolean): void {
      view.showCalls.push({ preserveFocus });
    },
    onDidDispose: disposeEmitter.event,
    fireDispose(): void {
      if (view.disposed) {
        return;
      }
      view.disposed = true;
      disposeEmitter.fire();
      receiveEmitter.clear();
      disposeEmitter.clear();
    },
  };

  state.webviewViews.push(view);
  return view;
}

export async function resolveMockWebviewView(
  viewId = 'shipsafe.dashboard',
  cspSource = 'vscode-webview://shipsafe-test-csp'
): Promise<MockWebviewView> {
  const registration = state.webviewViewProviders.find(
    (entry) => entry.viewId === viewId && !entry.disposed
  );
  if (!registration) {
    throw new Error(`No active WebviewViewProvider registered for "${viewId}"`);
  }
  const view = createMockWebviewView(viewId, cspSource);
  await registration.provider.resolveWebviewView(view, {}, {});
  return view;
}

const mockVscodeModule = {
  Position: MockPosition,
  Range: MockRange,
  Selection: MockSelection,
  TextEditorRevealType: MockTextEditorRevealType,
  DiagnosticSeverity: MockDiagnosticSeverity,
  Diagnostic: MockDiagnostic,
  CodeActionKind: MockCodeActionKind,
  CodeAction: MockCodeAction,
  ThemeColor: MockThemeColor,
  MarkdownString: MockMarkdownString,
  Hover: MockHover,
  WorkspaceEdit: MockWorkspaceEdit,
  EndOfLine: MockEndOfLine,
  Uri: MockUri,
  StatusBarAlignment: {
    Left: 1,
    Right: 2,
  },
  languages: {
    createDiagnosticCollection(name = 'default'): MockDiagnosticCollection {
      const entries = new Map<string, readonly MockDiagnostic[]>();
      const collection: MockDiagnosticCollection = {
        name,
        entries,
        disposed: false,
        set(uriOrEntries, diagnostics) {
          if (Array.isArray(uriOrEntries)) {
            for (const [uri, diags] of uriOrEntries) {
              if (!diags) {
                entries.delete(uri.toString());
              } else {
                entries.set(uri.toString(), diags);
              }
            }
          } else {
            const uri = uriOrEntries as MockUri;
            if (!diagnostics) {
              entries.delete(uri.toString());
            } else {
              entries.set(uri.toString(), diagnostics);
            }
          }
        },
        delete(uri: MockUri) {
          entries.delete(uri.toString());
        },
        clear() {
          entries.clear();
        },
        get(uri: MockUri) {
          return entries.get(uri.toString());
        },
        dispose() {
          collection.disposed = true;
          entries.clear();
        },
      };
      state.diagnosticCollections.push(collection);
      return collection;
    },
    registerCodeActionsProvider(
      selector: unknown,
      provider: unknown,
      metadata: unknown
    ): { dispose(): void } {
      const entry = { selector, provider, metadata };
      state.codeActionRegistrations.push(entry);
      return {
        dispose: () => {
          const idx = state.codeActionRegistrations.indexOf(entry);
          if (idx !== -1) {
            state.codeActionRegistrations.splice(idx, 1);
          }
        },
      };
    },
  },
  window: {
    get activeTextEditor() {
      return state.activeTextEditor;
    },
    createOutputChannel(name: string): MockOutputChannel {
      const channel: MockOutputChannel = {
        name,
        lines: [],
        shown: false,
        disposed: false,
        append(value: string) {
          channel.lines.push(value);
        },
        appendLine(value: string) {
          channel.lines.push(value);
        },
        clear() {
          channel.lines.length = 0;
        },
        show() {
          channel.shown = true;
        },
        dispose() {
          channel.disposed = true;
        },
      };
      state.outputChannels.push(channel);
      return channel;
    },
    createStatusBarItem(
      idOrAlignment: string | number = 1,
      alignmentOrPriority?: number,
      priorityArg?: number
    ): MockStatusBarItem {
      const id = typeof idOrAlignment === 'string' ? idOrAlignment : 'default';
      const alignment =
        typeof idOrAlignment === 'string' ? (alignmentOrPriority ?? 1) : idOrAlignment;
      const priority =
        typeof idOrAlignment === 'string' ? priorityArg : alignmentOrPriority;

      const item: MockStatusBarItem = {
        id,
        alignment,
        priority,
        name: undefined,
        text: '',
        tooltip: undefined,
        color: undefined,
        backgroundColor: undefined,
        command: undefined,
        accessibilityInformation: undefined,
        shown: false,
        disposed: false,
        show() {
          item.shown = true;
        },
        hide() {
          item.shown = false;
        },
        dispose() {
          item.disposed = true;
        },
      };
      state.statusBarItems.push(item);
      return item;
    },
    async showInformationMessage(
      message: string,
      ...items: unknown[]
    ): Promise<string | undefined> {
      state.infoMessages.push(message);
      const stringItems = items.filter((item): item is string => typeof item === 'string');
      state.infoMessageCalls.push({ message, items: stringItems });
      if (state.infoMessageResponder) {
        return await state.infoMessageResponder(message, stringItems);
      }
      if (
        state.infoMessageSelection !== undefined &&
        stringItems.includes(state.infoMessageSelection)
      ) {
        return state.infoMessageSelection;
      }
      return undefined;
    },
    showErrorMessage(message: string): Promise<string | undefined> {
      state.errorMessages.push(message);
      return Promise.resolve(undefined);
    },
    async showInputBox(options?: unknown): Promise<string | undefined> {
      state.inputBoxCalls.push(options);
      if (state.inputBoxResponder) {
        return await state.inputBoxResponder(options);
      }
      return state.inputBoxValue;
    },
    async showQuickPick<T>(
      items: readonly T[] | PromiseLike<readonly T[]>,
      options?: unknown
    ): Promise<T | undefined> {
      const resolved = await items;
      state.quickPickCalls.push({ items: resolved, options });
      return state.quickPickSelection as T | undefined;
    },
    showSaveDialog(options?: unknown): Promise<MockUri | undefined> {
      state.saveDialogCalls.push(options);
      return Promise.resolve(state.saveDialogTarget);
    },
    showTextDocument(
      document: unknown,
      options?: { selection?: MockRange }
    ): Promise<MockTextEditor> {
      state.shownDocuments.push(document);
      const revealedRanges: Array<{ range: MockRange; revealType?: number }> = [];
      const initialStart = options?.selection?.start ?? new MockPosition(0, 0);
      const initialEnd = options?.selection?.end ?? initialStart;
      const editor: MockTextEditor = {
        document: document as MockTextDocument,
        selection: new MockSelection(initialStart, initialEnd),
        revealedRanges,
        revealRange(range: MockRange, revealType?: number): void {
          revealedRanges.push({ range, revealType });
        },
      };
      state.shownEditors.push(editor);
      return Promise.resolve(editor);
    },
    registerWebviewViewProvider(
      viewId: string,
      provider: MockWebviewViewProviderRegistration['provider'],
      options?: MockWebviewViewProviderRegistration['options']
    ): { dispose(): void } {
      const entry: MockWebviewViewProviderRegistration = {
        viewId,
        provider,
        options,
        disposed: false,
      };
      state.webviewViewProviders.push(entry);
      return {
        dispose: () => {
          entry.disposed = true;
        },
      };
    },
  },
  commands: {
    registerCommand(
      command: string,
      callback: (...args: unknown[]) => unknown
    ): { dispose(): void } {
      state.commands.set(command, callback);
      return {
        dispose: () => {
          state.commands.delete(command);
        },
      };
    },
    async executeCommand(command: string, ...args: unknown[]): Promise<unknown> {
      state.executedCommands.push({ command, args });
      const handler = state.commands.get(command);
      if (handler) {
        return await handler(...args);
      }
      return undefined;
    },
  },
  workspace: {
    get workspaceFolders() {
      return state.workspaceFolders;
    },
    fs: {
      async writeFile(uri: MockUri, content: Uint8Array): Promise<void> {
        state.writtenFiles.push({
          uri,
          content: Buffer.from(content).toString('utf8'),
        });
      },
    },
    async openTextDocument(target: unknown): Promise<unknown> {
      state.openedDocuments.push(target);
      if (target instanceof MockUri) {
        let lines = [''];
        let text = '';
        try {
          text = fsSync.readFileSync(target.fsPath, 'utf8');
          lines = text.split(/\r?\n/);
        } catch {
          // Non-existent file in pure unit mocks
        }
        const ext = path.extname(target.fsPath).toLowerCase();
        const languageId =
          ext === '.json' || ext === '.jsonc'
            ? 'json'
            : ext === '.py'
              ? 'python'
              : ext === '.html'
                ? 'html'
                : ext === '.sql'
                  ? 'sql'
                  : 'typescript';
        return {
          uri: target,
          fileName: target.fsPath,
          languageId,
          eol: MockEndOfLine.LF,
          lineCount: lines.length,
          lineAt: (idx: number) => ({ text: lines[idx] ?? '' }),
          save: async () => true,
        };
      }
      return target;
    },
    async applyEdit(edit: MockWorkspaceEdit): Promise<boolean> {
      state.appliedEdits.push(edit);
      return true;
    },
    getWorkspaceFolder(uri: MockUri): MockWorkspaceFolder | undefined {
      const target = uri.fsPath.toLowerCase();
      return state.workspaceFolders.find((folder) => {
        const root = folder.uri.fsPath.toLowerCase();
        return target === root || target.startsWith(`${root}${path.sep}`);
      });
    },
    getConfiguration(_section?: string): {
      get<T>(key: string, defaultValue: T): T;
    } {
      return {
        get<T>(key: string, defaultValue: T): T {
          if (key === 'scanOnSave') {
            return state.scanOnSave as unknown as T;
          }
          return defaultValue;
        },
      };
    },
    onDidSaveTextDocument: state.saveEmitter.event,
    onDidCloseTextDocument: state.closeEmitter.event,
  },
  env: {
    clipboard: {
      async writeText(value: string): Promise<void> {
        state.clipboardText = value;
      },
    },
    async openExternal(target: MockUri): Promise<boolean> {
      state.openedExternalUrls.push(target.toString());
      return true;
    },
  },
};

let installed = false;

export function installVscodeMock(): void {
  if (installed) {
    return;
  }
  installed = true;

  const moduleInternal = Module as unknown as {
    _load: (request: string, parent: unknown, isMain: boolean) => unknown;
  };
  const originalLoad = moduleInternal._load;
  moduleInternal._load = function patchedLoad(
    request: string,
    parent: unknown,
    isMain: boolean
  ): unknown {
    if (request === 'vscode') {
      return mockVscodeModule;
    }
    return originalLoad.call(this, request, parent, isMain);
  };
}
