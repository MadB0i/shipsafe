import * as vscode from 'vscode';
import { calculateScore, deduplicateFindings, sortFindings } from '../scanner/engine';
import type { Finding, ScanResult, ScoreBreakdown, Severity } from '../types';

/** Diagnostic source label attached to all ShipSafe editor diagnostics. */
export const SHIPSAFE_DIAGNOSTIC_SOURCE = 'ShipSafe';

interface DiagnosticEntry {
  readonly diagnostic: vscode.Diagnostic;
  readonly finding: Finding;
}

function toUriKey(uri: vscode.Uri): string {
  if (uri.scheme === 'file') {
    const canonical = vscode.Uri.file(uri.fsPath).toString();
    return process.platform === 'win32' ? canonical.toLowerCase() : canonical;
  }
  return uri.toString();
}

function mapSeverity(severity: Severity): vscode.DiagnosticSeverity {
  switch (severity) {
    case 'critical':
      return vscode.DiagnosticSeverity.Error;
    case 'high':
    case 'medium':
      return vscode.DiagnosticSeverity.Warning;
    case 'info':
      return vscode.DiagnosticSeverity.Information;
  }
}

function createDiagnosticRange(finding: Finding): vscode.Range {
  const startLine = Math.max(0, finding.line - 1);
  const startColumn = Math.max(0, finding.column - 1);
  const endLine = Math.max(startLine, finding.endLine - 1);
  const endColumn =
    endLine === startLine
      ? Math.max(startColumn, finding.endColumn - 1)
      : Math.max(0, finding.endColumn - 1);

  return new vscode.Range(startLine, startColumn, endLine, endColumn);
}

function toDiagnostic(finding: Finding): vscode.Diagnostic {
  const diagnostic = new vscode.Diagnostic(
    createDiagnosticRange(finding),
    `[${finding.ruleId}] ${finding.title}: ${finding.message}`,
    mapSeverity(finding.severity)
  );
  diagnostic.source = SHIPSAFE_DIAGNOSTIC_SOURCE;
  diagnostic.code = finding.ruleId;
  return diagnostic;
}

function extractDiagnosticCode(code: vscode.Diagnostic['code']): string | undefined {
  if (code === undefined) {
    return undefined;
  }
  if (typeof code === 'string' || typeof code === 'number') {
    return String(code);
  }
  return String(code.value);
}

function codesMatch(
  left: vscode.Diagnostic['code'],
  right: vscode.Diagnostic['code']
): boolean {
  const leftVal = extractDiagnosticCode(left);
  const rightVal = extractDiagnosticCode(right);
  return leftVal !== undefined && leftVal === rightVal;
}

function rangeSpanScore(range: vscode.Range): number {
  const lineSpan = range.end.line - range.start.line;
  const charSpan = range.end.character - range.start.character;
  return lineSpan * 10_000 + Math.max(0, charSpan);
}

function horizontalDistanceToRange(range: vscode.Range, position: vscode.Position): number {
  if (position.line === range.start.line && position.character < range.start.character) {
    return range.start.character - position.character;
  }
  if (position.line === range.end.line && position.character > range.end.character) {
    return position.character - range.end.character;
  }
  return 0;
}

/**
 * Manages ShipSafe's VS Code DiagnosticCollection and per-URI finding index
 * so workspace scans and debounced single-file rescans stay synchronized.
 */
export class DiagnosticsManager implements vscode.Disposable {
  private readonly collection: vscode.DiagnosticCollection;
  private readonly findingsByUri = new Map<string, Finding[]>();
  private readonly entriesByUri = new Map<string, DiagnosticEntry[]>();
  private readonly urisByKey = new Map<string, vscode.Uri>();

  constructor(collection?: vscode.DiagnosticCollection) {
    this.collection = collection ?? vscode.languages.createDiagnosticCollection('shipsafe');
  }

  /**
   * Replace all stored diagnostics and findings with the results of a workspace scan.
   */
  applyWorkspaceScan(result: ScanResult): ScoreBreakdown {
    this.clear();

    const grouped = new Map<string, { uri: vscode.Uri; findings: Finding[] }>();
    for (const finding of result.findings) {
      const uri = vscode.Uri.file(finding.filePath);
      const key = toUriKey(uri);
      const existing = grouped.get(key);
      if (existing) {
        existing.findings.push(finding);
      } else {
        grouped.set(key, { uri, findings: [finding] });
      }
    }

    const batch: Array<[vscode.Uri, readonly vscode.Diagnostic[]]> = [];
    for (const [key, group] of grouped) {
      const sorted = sortFindings(deduplicateFindings(group.findings));
      const entries = sorted.map((finding) => ({
        diagnostic: toDiagnostic(finding),
        finding,
      }));

      this.findingsByUri.set(key, sorted);
      this.entriesByUri.set(key, entries);
      this.urisByKey.set(key, group.uri);
      batch.push([group.uri, entries.map((entry) => entry.diagnostic)]);
    }

    if (batch.length > 0) {
      this.collection.set(batch);
    }

    return this.getScoreBreakdown();
  }

  /**
   * Update diagnostics and findings solely for `fileUri` without disturbing other files,
   * then return the recomputed aggregate Launch Readiness Score.
   */
  applyFileScan(fileUri: vscode.Uri, result: ScanResult): ScoreBreakdown {
    const key = toUriKey(fileUri);
    const previousUri = this.urisByKey.get(key);
    if (previousUri && previousUri.toString() !== fileUri.toString()) {
      this.collection.delete(previousUri);
    }

    const sorted = sortFindings(deduplicateFindings(result.findings));
    if (sorted.length === 0) {
      this.findingsByUri.delete(key);
      this.entriesByUri.delete(key);
      this.urisByKey.delete(key);
      this.collection.delete(fileUri);
      return this.getScoreBreakdown();
    }

    const entries = sorted.map((finding) => ({
      diagnostic: toDiagnostic(finding),
      finding,
    }));

    this.findingsByUri.set(key, sorted);
    this.entriesByUri.set(key, entries);
    this.urisByKey.set(key, fileUri);
    this.collection.set(
      fileUri,
      entries.map((entry) => entry.diagnostic)
    );

    return this.getScoreBreakdown();
  }

  /**
   * Remove diagnostics and tracked findings for a deleted or excluded file URI
   * (including any tracked children when `uri` is a deleted directory).
   */
  removeUri(uri: vscode.Uri): ScoreBreakdown {
    const key = toUriKey(uri);
    const prefix = key.endsWith('/') ? key : `${key}/`;
    const toRemove: string[] = [];

    for (const trackedKey of this.urisByKey.keys()) {
      if (trackedKey === key || trackedKey.startsWith(prefix)) {
        toRemove.push(trackedKey);
      }
    }

    for (const removeKey of toRemove) {
      const trackedUri = this.urisByKey.get(removeKey);
      if (trackedUri) {
        this.collection.delete(trackedUri);
      }
      this.findingsByUri.delete(removeKey);
      this.entriesByUri.delete(removeKey);
      this.urisByKey.delete(removeKey);
    }

    return this.getScoreBreakdown();
  }

  /**
   * Return sorted findings currently tracked for a specific file URI.
   */
  getFindingsForUri(uri: vscode.Uri): readonly Finding[] {
    return this.findingsByUri.get(toUriKey(uri))?.slice() ?? [];
  }

  /**
   * Resolve the underlying ShipSafe `Finding` corresponding to a VS Code `Diagnostic`.
   */
  findFindingForDiagnostic(
    uri: vscode.Uri,
    diagnostic: vscode.Diagnostic
  ): Finding | undefined {
    if (diagnostic.source !== undefined && diagnostic.source !== SHIPSAFE_DIAGNOSTIC_SOURCE) {
      return undefined;
    }

    const entries = this.entriesByUri.get(toUriKey(uri));
    if (!entries || entries.length === 0) {
      return undefined;
    }

    const byRef = entries.find((entry) => entry.diagnostic === diagnostic);
    if (byRef) {
      return byRef.finding;
    }

    const byExact = entries.find(
      (entry) =>
        entry.diagnostic.range.isEqual(diagnostic.range) &&
        codesMatch(entry.diagnostic.code, diagnostic.code) &&
        entry.diagnostic.message === diagnostic.message
    );
    if (byExact) {
      return byExact.finding;
    }

    const byRangeAndCode = entries.find(
      (entry) =>
        entry.diagnostic.range.isEqual(diagnostic.range) &&
        codesMatch(entry.diagnostic.code, diagnostic.code)
    );
    if (byRangeAndCode) {
      return byRangeAndCode.finding;
    }

    const byRangeAndMessage = entries.find(
      (entry) =>
        entry.diagnostic.range.isEqual(diagnostic.range) &&
        entry.diagnostic.message === diagnostic.message
    );
    return byRangeAndMessage?.finding;
  }

  /**
   * Find the best matching finding at `position`: exact range containment first,
   * followed by same-line proximity match.
   */
  findFindingAtPosition(uri: vscode.Uri, position: vscode.Position): Finding | undefined {
    const entries = this.entriesByUri.get(toUriKey(uri));
    if (!entries || entries.length === 0) {
      return undefined;
    }

    const exactMatches = entries.filter((entry) =>
      entry.diagnostic.range.contains(position)
    );
    if (exactMatches.length > 0) {
      // `entries` is already sorted by severity; break same-severity ties by narrowest span.
      let best = exactMatches[0];
      for (let i = 1; i < exactMatches.length; i++) {
        const candidate = exactMatches[i];
        if (
          candidate.finding.severity === best.finding.severity &&
          rangeSpanScore(candidate.diagnostic.range) < rangeSpanScore(best.diagnostic.range)
        ) {
          best = candidate;
        }
      }
      return best.finding;
    }

    const sameLineMatches = entries.filter(
      (entry) =>
        entry.diagnostic.range.start.line <= position.line &&
        position.line <= entry.diagnostic.range.end.line
    );
    if (sameLineMatches.length > 0) {
      let best = sameLineMatches[0];
      let bestDistance = horizontalDistanceToRange(best.diagnostic.range, position);
      for (let i = 1; i < sameLineMatches.length; i++) {
        const candidate = sameLineMatches[i];
        const dist = horizontalDistanceToRange(candidate.diagnostic.range, position);
        if (dist < bestDistance) {
          best = candidate;
          bestDistance = dist;
        }
      }
      return best.finding;
    }

    return undefined;
  }

  /**
   * Return all active findings across the workspace in deterministic sorted order.
   */
  getAllFindings(): Finding[] {
    const all: Finding[] = [];
    for (const list of this.findingsByUri.values()) {
      all.push(...list);
    }
    return sortFindings(deduplicateFindings(all));
  }

  /**
   * Compute the aggregate Launch Readiness Score across all active workspace findings.
   */
  getScoreBreakdown(): ScoreBreakdown {
    return calculateScore(this.getAllFindings());
  }

  /**
   * Remove all tracked findings and diagnostics.
   */
  clear(): void {
    this.collection.clear();
    this.findingsByUri.clear();
    this.entriesByUri.clear();
    this.urisByKey.clear();
  }

  /**
   * Dispose the underlying DiagnosticCollection and clear internal caches.
   */
  dispose(): void {
    this.clear();
    this.collection.dispose();
  }
}
