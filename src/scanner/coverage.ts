import type { SkipReasonCounts } from '../types';
import type { LaunchVerdict } from '../vscode/sidebarTypes';

/**
 * Map a 0–100 Launch Readiness Score and scanned file count to its Launch Verdict
 * label and semantic tone.
 *
 * When `filesScanned === 0`, explicitly returns `NOT ASSESSED` (`neutral`) so an
 * empty or completely skipped workspace is never reported as `READY TO SHIP`.
 */
export function getScoreVerdict(score: number, filesScanned?: number): LaunchVerdict {
  if (typeof filesScanned === 'number' && filesScanned <= 0) {
    return { label: 'NOT ASSESSED', tone: 'neutral' };
  }

  const normalized = Number.isFinite(score) ? Math.max(0, Math.min(100, score)) : 0;

  if (normalized >= 100) {
    return { label: 'READY TO SHIP', tone: 'safe' };
  }
  if (normalized >= 80) {
    return { label: 'ALMOST READY', tone: 'medium' };
  }
  if (normalized >= 50) {
    return { label: 'FIX BEFORE LAUNCH', tone: 'high' };
  }
  return { label: 'DO NOT SHIP', tone: 'critical' };
}

/**
 * Compute counts of skipped files that represent incomplete scan coverage
 * (files exceeding the 500 KB limit or unreadable files).
 */
export function getIncompleteCoverageCounts(
  skipReasons?: SkipReasonCounts
): {
  readonly tooLarge: number;
  readonly unreadable: number;
  readonly totalIncomplete: number;
} {
  const tooLarge = Math.max(0, skipReasons?.['too-large'] ?? 0);
  const unreadable = Math.max(0, skipReasons?.['not-found'] ?? 0);
  const totalIncomplete = tooLarge + unreadable;

  return { tooLarge, unreadable, totalIncomplete };
}

/**
 * Format a concise human-readable incomplete-coverage note (for example:
 * `"1 file skipped (>500 KB)"`), or empty string when all eligible files were scanned.
 */
export function formatIncompleteCoverageText(
  skipReasons?: SkipReasonCounts
): string {
  const { tooLarge, unreadable, totalIncomplete } = getIncompleteCoverageCounts(skipReasons);

  if (totalIncomplete <= 0) {
    return '';
  }

  const noun = totalIncomplete === 1 ? 'file' : 'files';
  if (tooLarge > 0 && unreadable === 0) {
    return `${tooLarge} ${tooLarge === 1 ? 'file' : 'files'} skipped (>500 KB)`;
  }
  if (tooLarge > 0) {
    return `${totalIncomplete} ${noun} skipped (${tooLarge} >500 KB)`;
  }
  return `${totalIncomplete} ${noun} skipped (unreadable)`;
}

/**
 * Format a coverage fallback note when 0 eligible files were scanned.
 */
export function formatUnassessedCoverageText(
  filesSkipped = 0,
  skipReasons?: SkipReasonCounts
): string {
  const incompleteText = formatIncompleteCoverageText(skipReasons);
  if (incompleteText) {
    return `no eligible files scanned (${incompleteText})`;
  }
  if (filesSkipped > 0) {
    const noun = filesSkipped === 1 ? 'entry' : 'entries';
    return `no eligible files scanned (${filesSkipped} excluded ${noun})`;
  }
  return 'no eligible files scanned';
}
