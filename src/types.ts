/** Severity levels ordered from highest to lowest impact on Launch Readiness Score. */
export type Severity = 'critical' | 'high' | 'medium' | 'info';

/** Rule availability tier enforced by ShipSafe licensing checks. */
export type RuleTier = 'free' | 'pro';

/** Reason a filesystem entry was skipped during workspace or single-file scanning. */
export type SkippedFileReason =
  | 'not-found'
  | 'not-a-file'
  | 'ignored-dir'
  | 'lockfile'
  | 'gitignored'
  | 'too-large'
  | 'binary'
  | 'shipsafeignore';

/** Count of skipped entries keyed by skip reason. */
export type SkipReasonCounts = Readonly<Partial<Record<SkippedFileReason, number>>>;

/** Scan coverage counts passed to status bar and verdict helpers. */
export interface ScanCoverageSummary {
  readonly filesScanned: number;
  readonly filesSkipped?: number;
  readonly skipReasons?: SkipReasonCounts;
}

/** High-level classification for security findings. */
export type RuleCategory = 'secrets' | 'misconfig';

/** A text file inspected by the ShipSafe file walker. */
export interface WalkedFile {
  /** Normalized absolute filesystem path. */
  readonly absolutePath: string;
  /** POSIX-style path relative to the workspace root (e.g. "src/lib/supabase.ts"). */
  readonly relativePath: string;
  /** Basename of the file (e.g. ".env.local", "route.ts"). */
  readonly fileName: string;
  /** Lowercase extension including leading dot, or empty string if none. */
  readonly extension: string;
  /** Decoded UTF-8 file contents. */
  readonly content: string;
  /** File contents split into lines (CR/LF stripped). */
  readonly lines: readonly string[];
  /** File size in bytes on disk. */
  readonly sizeBytes: number;
  /**
   * True for active environment files (e.g. ".env", ".env.local", ".env.production"),
   * excluding sample/template files such as ".env.example", ".env.sample", and ".env.template".
   */
  readonly isEnvFile: boolean;
  /** True when the file matches an active .gitignore rule in the workspace. */
  readonly isGitIgnored: boolean;
}

/** Parsed root package.json metadata available to rules. */
export interface WorkspacePackageJson {
  readonly name?: string;
  readonly dependencies?: Readonly<Record<string, string>>;
  readonly devDependencies?: Readonly<Record<string, string>>;
}

/** Workspace-level metadata provided alongside each file during rule evaluation. */
export interface WorkspaceContext {
  /** Normalized absolute path to the workspace root directory. */
  readonly rootPath: string;
  /** True if at least one .gitignore file was discovered in the workspace. */
  readonly hasGitignore: boolean;
  /** True specifically if a root-level .gitignore file exists. */
  readonly hasRootGitignore: boolean;
  /** POSIX-style relative paths of discovered .gitignore files. */
  readonly gitignorePaths: readonly string[];
  /** Combined dependency and devDependency names from root package.json, if present. */
  readonly packageDependencies: ReadonlySet<string>;
  /** Parsed root package.json subset, if present and valid JSON. */
  readonly packageJson?: WorkspacePackageJson;
}

/** Input passed to every rule's evaluate function. */
export interface RuleContext {
  readonly file: WalkedFile;
  readonly workspace: WorkspaceContext;
}

/** Raw match produced by a rule before enrichment, redaction, and prompt building. */
export interface RuleMatch {
  /** 1-based line number where the issue occurs. */
  readonly line: number;
  /** Optional 1-based start column (defaults to 1). */
  readonly column?: number;
  /** Optional 1-based end line number (defaults to `line`). */
  readonly endLine?: number;
  /** Optional 1-based end column number. */
  readonly endColumn?: number;
  /** Optional custom code snippet; defaults to the source line at `line`. */
  readonly snippet?: string;
  /** Optional match-specific severity overriding `rule.severity` (e.g., `info` for Firebase client config). */
  readonly severity?: Severity;
  /** Optional match-specific title overriding `rule.title` (e.g., per-provider token labels). */
  readonly title?: string;
  /** Optional match-specific message overriding `rule.explanation`. */
  readonly message?: string;
  /** Optional match-specific root cause explanation overriding `rule.explanation`. */
  readonly explanation?: string;
  /** Optional match-specific remediation guidance overriding `rule.fixPromptTemplate`. */
  readonly fixPromptTemplate?: string;
  /**
   * Exact matched secret substrings to redact in addition to regex-based fallback redaction.
   * Raw secrets are never preserved in `Finding.snippet` or `Finding.fixPrompt`.
   */
  readonly secretMatches?: readonly string[];
  /** Optional additional context included (after redaction) in the generated AI fix prompt. */
  readonly extraContext?: string;
}

/** Declarative security rule definition evaluated locally against walked files. */
export interface Rule {
  readonly id: string;
  readonly title: string;
  readonly severity: Severity;
  readonly category: RuleCategory;
  readonly tier: RuleTier;
  readonly explanation: string;
  readonly fixPromptTemplate: string;
  evaluate(ctx: RuleContext): RuleMatch[];
}

/** Enriched, deduplicated, redacted security finding ready for diagnostics and UI. */
export interface Finding {
  /** Deterministic identifier (`${ruleId}:${relativePath}:${line}:${column}`). */
  readonly id: string;
  readonly ruleId: string;
  readonly title: string;
  readonly severity: Severity;
  readonly category: RuleCategory;
  readonly tier: RuleTier;
  /** Absolute filesystem path to the file containing this finding. */
  readonly filePath: string;
  /** POSIX-style path relative to the workspace root. */
  readonly relativePath: string;
  /** 1-based line number. */
  readonly line: number;
  /** 1-based start column. */
  readonly column: number;
  /** 1-based end line number. */
  readonly endLine: number;
  /** 1-based end column number. */
  readonly endColumn: number;
  /** Redacted single-line snippet safe for sidebar and prompt display. */
  readonly snippet: string;
  /** Human-readable diagnostic message. */
  readonly message: string;
  /** Rule-level or match-specific explanation of why the pattern is dangerous. */
  readonly explanation: string;
  /** Optional match-specific remediation guidance (preserved for reports/master prompts). */
  readonly remediation?: string;
  /** Ready-to-paste AI fix prompt with all secrets redacted. */
  readonly fixPrompt: string;
}

/** Launch Readiness Score calculation breakdown (0–100). */
export interface ScoreBreakdown {
  /** Final Launch Readiness Score clamped to [0, 100]. */
  readonly score: number;
  readonly criticalCount: number;
  readonly highCount: number;
  readonly mediumCount: number;
  readonly infoCount?: number;
  readonly totalFindings: number;
  /** Total penalty points deducted prior to clamping at 0. */
  readonly penaltyPoints: number;
}

/** Optional configuration overrides for workspace or single-file scans. */
export interface ScanOptions {
  readonly rules?: readonly Rule[];
  readonly maxFileSizeBytes?: number;
  readonly extraIgnoreDirs?: readonly string[];
  readonly extraIgnoreGlobs?: readonly string[];
}

/** Complete output returned by `scanWorkspace` and `scanFile`. */
export interface ScanResult {
  readonly workspaceRoot: string;
  readonly mode: 'workspace' | 'file';
  /** POSIX relative path of the target file when `mode === 'file'`. */
  readonly targetFile?: string;
  readonly scannedAt: string;
  readonly durationMs: number;
  readonly filesScanned: number;
  readonly filesSkipped: number;
  readonly skipReasons?: SkipReasonCounts;
  /** Count of raw rule matches suppressed via inline `shipsafe-ignore` comments. */
  readonly ignoredCount?: number;
  readonly ruleCount: number;
  readonly findings: Finding[];
  readonly score: ScoreBreakdown;
}
