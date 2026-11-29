import * as path from 'node:path';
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
  constructor(public value = '') {}
}

export class MockUri {
  static file(filePath: string): MockUri {
    const resolved = path.resolve(filePath);
    const posix = resolved.replace(/\\/g, '/');
    const withLeadingSlash = posix.startsWith('/') ? posix : `/${posix}`;
    const encoded = withLeadingSlash.replace(/^\/([A-Za-z]):/, (_m, drive: string) => `/${drive.toLowerCase()}%3A`);
    return new MockUri('file', resolved, `file://${encoded}`);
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

export interface MockTextEditor {
  document: MockTextDocument;
  selection: { active: MockPosition };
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

export interface MockVscodeState {
  workspaceFolders: MockWorkspaceFolder[];
  activeTextEditor: MockTextEditor | undefined;
  scanOnSave: boolean;
  clipboardText: string;
  infoMessages: string[];
  errorMessages: string[];
  commands: Map<string, (...args: unknown[]) => unknown>;
  diagnosticCollections: MockDiagnosticCollection[];
  statusBarItems: MockStatusBarItem[];
  outputChannels: MockOutputChannel[];
  codeActionRegistrations: Array<{ selector: unknown; provider: unknown; metadata: unknown }>;
  saveEmitter: MockEmitter<MockTextDocument>;
  closeEmitter: MockEmitter<MockTextDocument>;
}

const state: MockVscodeState = {
  workspaceFolders: [],
  activeTextEditor: undefined,
  scanOnSave: true,
  clipboardText: '',
  infoMessages: [],
  errorMessages: [],
  commands: new Map(),
  diagnosticCollections: [],
  statusBarItems: [],
  outputChannels: [],
  codeActionRegistrations: [],
  saveEmitter: new MockEmitter<MockTextDocument>(),
  closeEmitter: new MockEmitter<MockTextDocument>(),
};

export function resetMockVscode(): MockVscodeState {
  state.workspaceFolders = [];
  state.activeTextEditor = undefined;
  state.scanOnSave = true;
  state.clipboardText = '';
  state.infoMessages.length = 0;
  state.errorMessages.length = 0;
  state.commands.clear();
  state.diagnosticCollections.length = 0;
  state.statusBarItems.length = 0;
  state.outputChannels.length = 0;
  state.codeActionRegistrations.length = 0;
  state.saveEmitter.clear();
  state.closeEmitter.clear();
  return state;
}

export function getMockVscodeState(): MockVscodeState {
  return state;
}

const mockVscodeModule = {
  Position: MockPosition,
  Range: MockRange,
  DiagnosticSeverity: MockDiagnosticSeverity,
  Diagnostic: MockDiagnostic,
  CodeActionKind: MockCodeActionKind,
  CodeAction: MockCodeAction,
  ThemeColor: MockThemeColor,
  MarkdownString: MockMarkdownString,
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
    showInformationMessage(message: string): Promise<string | undefined> {
      state.infoMessages.push(message);
      return Promise.resolve(undefined);
    },
    showErrorMessage(message: string): Promise<string | undefined> {
      state.errorMessages.push(message);
      return Promise.resolve(undefined);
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
  },
  workspace: {
    get workspaceFolders() {
      return state.workspaceFolders;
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
