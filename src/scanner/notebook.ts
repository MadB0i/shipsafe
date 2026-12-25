import type { WalkedFile } from '../types';

/** A joined text block extracted from a Jupyter `.ipynb` cell source or output array. */
export interface NotebookVirtualBlock {
  /** Combined string after joining array chunks. */
  readonly text: string;
  /** Approximate 1-based JSON line number where this cell/output starts. */
  readonly startLine: number;
}

function findApproximateLineForText(content: string, needle: string, fromOffset = 0): { line: number; nextOffset: number } {
  if (!needle) {
    return { line: 1, nextOffset: fromOffset };
  }
  const sample = JSON.stringify(needle).slice(1, -1).slice(0, 32);
  let idx = content.indexOf(sample, fromOffset);
  if (idx === -1) {
    idx = content.indexOf(sample);
  }
  if (idx === -1) {
    return { line: 1, nextOffset: fromOffset };
  }
  let line = 1;
  for (let i = 0; i < idx; i++) {
    if (content.charCodeAt(i) === 10) {
      line++;
    }
  }
  return { line, nextOffset: idx + sample.length };
}

function collectJoinedChunk(
  out: NotebookVirtualBlock[],
  content: string,
  raw: unknown,
  cursor: { offset: number }
): void {
  if (!Array.isArray(raw) || raw.length <= 1) {
    return;
  }
  const stringItems = raw.filter((item): item is string => typeof item === 'string');
  if (stringItems.length <= 1) {
    return;
  }
  const joined = stringItems.join('');
  if (!joined.trim()) {
    return;
  }
  const firstChunk = stringItems.find((s) => s.trim().length > 0) ?? '';
  const located = findApproximateLineForText(content, firstChunk, cursor.offset);
  cursor.offset = located.nextOffset;
  out.push({ text: joined, startLine: located.line });
}

/**
 * Parse a Jupyter notebook (`.ipynb`) and return virtual joined text blocks for
 * multi-element `source[]`, `outputs[].text[]`, `outputs[].traceback[]`, and
 * `outputs[].data["text/plain"][]` arrays so secrets split across JSON array
 * elements are still detected and redacted cleanly.
 */
export function extractNotebookVirtualBlocks(file: WalkedFile): NotebookVirtualBlock[] {
  if (file.extension !== '.ipynb') {
    return [];
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(file.content);
  } catch {
    return [];
  }

  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return [];
  }

  const cells = (parsed as Record<string, unknown>).cells;
  if (!Array.isArray(cells)) {
    return [];
  }

  const blocks: NotebookVirtualBlock[] = [];
  const cursor = { offset: 0 };

  for (const cell of cells) {
    if (!cell || typeof cell !== 'object' || Array.isArray(cell)) {
      continue;
    }
    const cellRecord = cell as Record<string, unknown>;
    collectJoinedChunk(blocks, file.content, cellRecord.source, cursor);

    if (!Array.isArray(cellRecord.outputs)) {
      continue;
    }
    for (const output of cellRecord.outputs) {
      if (!output || typeof output !== 'object' || Array.isArray(output)) {
        continue;
      }
      const outRecord = output as Record<string, unknown>;
      collectJoinedChunk(blocks, file.content, outRecord.text, cursor);
      collectJoinedChunk(blocks, file.content, outRecord.traceback, cursor);

      const data = outRecord.data;
      if (data && typeof data === 'object' && !Array.isArray(data)) {
        for (const val of Object.values(data as Record<string, unknown>)) {
          collectJoinedChunk(blocks, file.content, val, cursor);
        }
      }
    }
  }

  return blocks;
}
