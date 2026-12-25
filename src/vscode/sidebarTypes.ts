import type { PlanTier } from '../licensing/licenseService';
import type {
  RuleCategory,
  RuleTier,
  ScoreBreakdown,
  Severity,
  SkipReasonCounts,
} from '../types';

/** Semantic visual tone mapped from the Launch Readiness Score. */
export type LaunchVerdictTone = 'critical' | 'high' | 'medium' | 'safe' | 'neutral';

/** Launch Readiness Verdict badge shown in the sidebar hero. */
export interface LaunchVerdict {
  readonly label:
    | 'DO NOT SHIP'
    | 'FIX BEFORE LAUNCH'
    | 'ALMOST READY'
    | 'READY TO SHIP'
    | 'NOT ASSESSED';
  readonly tone: LaunchVerdictTone;
}

/** Severity filter options persisted in sidebar Webview state. */
export type SidebarSeverityFilter = 'all' | Severity;

/** Serialized finding item passed from the extension host to the sidebar Webview. */
export interface SidebarFindingItem {
  readonly id: string;
  readonly ruleId: string;
  readonly title: string;
  readonly severity: Severity;
  readonly category: RuleCategory;
  readonly tier: RuleTier;
  readonly locked: boolean;
  readonly filePath?: string;
  readonly relativePath?: string;
  readonly line?: number;
  readonly column?: number;
  readonly endLine?: number;
  readonly endColumn?: number;
  readonly snippet?: string;
  readonly message?: string;
  readonly explanation?: string;
}

/** Complete sidebar dashboard view model sent from the extension host. */
export interface SidebarDashboardState {
  readonly status: 'idle' | 'scanning' | 'ready' | 'error';
  readonly plan: PlanTier;
  readonly licenseKeyMasked?: string;
  readonly errorMessage?: string;
  readonly workspaceName?: string;
  readonly filesScanned: number;
  readonly filesSkipped?: number;
  readonly skipReasons?: SkipReasonCounts;
  readonly ignoredCount?: number;
  readonly durationMs: number;
  readonly scannedAt?: string;
  readonly score: ScoreBreakdown;
  readonly findings: readonly SidebarFindingItem[];
}

/** Typed messages sent from the extension host to the sidebar Webview. */
export type SidebarToWebviewMessage =
  | { readonly type: 'state'; readonly payload: SidebarDashboardState }
  | { readonly type: 'copied'; readonly scope: 'single' | 'all'; readonly findingId?: string };

/** Typed messages sent from the sidebar Webview back to the extension host. */
export type WebviewToSidebarMessage =
  | { readonly type: 'ready' }
  | { readonly type: 'scanWorkspace' }
  | {
      readonly type: 'openFinding';
      readonly findingId: string;
      readonly filePath: string;
      readonly line: number;
      readonly column: number;
      readonly endLine?: number;
      readonly endColumn?: number;
    }
  | { readonly type: 'copyFixPrompt'; readonly findingId: string }
  | { readonly type: 'ignoreFinding'; readonly findingId: string }
  | { readonly type: 'copyAllFixPrompts' }
  | { readonly type: 'exportReport' }
  | { readonly type: 'activateLicense' }
  | { readonly type: 'deactivateLicense' }
  | { readonly type: 'upgradeToPro' }
  | { readonly type: 'installPreCommitHook' };
