import type { Rule, RuleContext, RuleMatch } from '../types';
import {
  extractBalancedBlock,
  extractStaticStringLiteral,
  getCodeOnlyMaskedContent,
  getCommentMaskedContent,
  hasDynamicTemplateOrConcat,
  isDotEnvFile,
  isMarkdownDocFile,
  isPlaceholderSecret,
  isSqlFile,
  matchAllSafe,
  offsetRangeToLocation,
  prevNonWhitespaceChar,
  sortRuleMatches,
  splitTopLevelCommaList,
} from './helpers';

const CLIENT_SECRET_ENV_RE =
  /\b((?:NEXT_PUBLIC_|VITE_|EXPO_PUBLIC_|NUXT_PUBLIC_|PUBLIC_)[A-Z0-9_]*(?:SECRET|PRIVATE|SERVICE_ROLE|API_SECRET|DB_PASS|ADMIN)[A-Z0-9_]*)\b/g;

const NON_SECRET_ENV_SUFFIX_RE =
  /_(?:URL|URI|EMAIL|HOST|PORT|DOMAIN|ORIGIN|ENDPOINT|PATH|NAME|ID|ENABLED|FLAG|LABEL|TITLE|MODE|REGION)$/;

const DOTENV_ASSIGNMENT_RE = /^\s*(?:export\s+)?([A-Z0-9_]+)\s*=\s*(.*)$/;

const FIRESTORE_ALLOW_TRUE_RE =
  /\ballow\s+(?:read|write|create|update|delete|get|list)(?:\s*,\s*(?:read|write|create|update|delete|get|list))*\s*:\s*if\s+(?:\(\s*true\s*\)|true)(?=\s*(?:;|\r?\n|$|\}|\|\|))/g;

const RTDB_WILDCARD_RE = /"\.(?:read|write)"\s*:\s*(?:true|"true")\b/g;

const SQL_DISABLE_RLS_RE = /\bDISABLE\s+ROW\s+LEVEL\s+SECURITY\b/i;
const SQL_CREATE_ALTER_POLICY_RE = /\b(?:CREATE|ALTER)\s+POLICY\b/i;
const SQL_RESTRICTIVE_POLICY_RE = /\bAS\s+RESTRICTIVE\b/i;
const SQL_POLICY_FOR_RE = /\bFOR\s+(ALL|SELECT|INSERT|UPDATE|DELETE)\b/i;
const SQL_TRUE_POLICY_EXPR_RE =
  /\b(?:USING|WITH\s+CHECK)\s*\(\s*\(*\s*(?:true|1\s*=\s*1)\s*\)*\s*\)/i;
const CODE_DISABLE_RLS_RE =
  /\bALTER\s+TABLE\s+[`"'\w.]+\s+DISABLE\s+ROW\s+LEVEL\s+SECURITY\b/gi;

const CORS_ORIGIN_WILDCARD_RE =
  /(?:^|[,{\s])['"]?origin['"]?\s*:\s*(?:(['"`])\*(\1)|\[\s*(['"`])\*(\3)\s*\])/i;
const CORS_CREDENTIALS_TRUE_RE =
  /(?:^|[,{\s])['"]?credentials['"]?\s*:\s*(?:true|['"`]true['"`])\b/i;
const CORS_ALLOWED_AUTH_HEADERS_RE =
  /(?:^|[,{\s])['"]?(?:allowedHeaders|Access-Control-Allow-Headers)['"]?\s*:\s*(?:\[[^\]]*?(?:authorization|cookie|x-auth-token|x-api-key)[^\]]*?\]|['"`][^'"`]*(?:authorization|cookie|x-auth-token|x-api-key)[^'"`]*['"`])/i;
const HEADER_ALLOW_ORIGIN_PROP_RE =
  /(?:^|[,{\s])['"]Access-Control-Allow-Origin['"]\s*:\s*['"`]\*['"`]/i;
const HEADER_ALLOW_CREDENTIALS_PROP_RE =
  /(?:^|[,{\s])['"]Access-Control-Allow-Credentials['"]\s*:\s*(?:true|['"`]true['"`])\b/i;

const SET_HEADER_ALLOW_ORIGIN_RE =
  /\.(?:setHeader|header|set|append)\s*\(\s*(['"`])Access-Control-Allow-Origin\1\s*,\s*(['"`])\*\2\s*\)/gi;
const NEXT_HEADER_ALLOW_ORIGIN_RE =
  /\{\s*['"]?key['"]?\s*:\s*(['"`])Access-Control-Allow-Origin\1\s*,\s*['"]?value['"]?\s*:\s*(['"`])\*\2\s*,?\s*\}|\{\s*['"]?value['"]?\s*:\s*(['"`])\*\3\s*,\s*['"]?key['"]?\s*:\s*(['"`])Access-Control-Allow-Origin\4\s*,?\s*\}/gi;
const RAW_HEADER_ALLOW_ORIGIN_RE = /\bAccess-Control-Allow-Origin\s*:\s*\*(?=\s|$)/gi;

const DANGEROUSLY_SET_HTML_RE = /\bdangerouslySetInnerHTML\b\s*[:=]\s*\{/g;
const INNER_HTML_ASSIGN_RE = /\.\s*innerHTML\s*(?:\+=|=(?!=))/g;
const DOMPURIFY_CALL_RE = /^(?:[A-Za-z_$][\w$]*\.)?(?:isomorphic)?dompurify\.sanitize\s*\(/i;

const EVAL_CALL_RE = /\beval\s*\(/g;
const NEW_FUNCTION_RE = /\bnew\s+Function\s*\(/g;

const EXEC_CALL_RE = /\b(exec|execSync)\s*\(/g;
const REGEX_RECEIVER_NAME_RE =
  /^(?:re|reg|regex|regexp|pattern|matcher|rx|expr)$|(?:Regex|RegExp|Pattern|Matcher|Rx)$|[a-z0-9]Re$/;

const JWT_SIGN_RE = /\b(?:jwt|jsonwebtoken)\s*\.\s*sign\s*\(/g;

const ENV_TLS_DISABLE_RE =
  /^\s*(?:export\s+)?NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*(['"]?)(?:0|false)\1\s*$/gm;
const CODE_TLS_DISABLE_RE =
  /(?:['"]NODE_TLS_REJECT_UNAUTHORIZED['"]|\bNODE_TLS_REJECT_UNAUTHORIZED\b)\s*(?:=(?!=)|:)\s*(['"`]?)(?:0|false)\1(?![A-Za-z0-9_])/g;
const PROCESS_ENV_BRACKET_TLS_RE =
  /process\.env\[(['"])NODE_TLS_REJECT_UNAUTHORIZED\1\]\s*=(?!=)\s*(['"`]?)(?:0|false)\2(?![A-Za-z0-9_])/g;
const REJECT_UNAUTH_FALSE_RE =
  /(?:['"]rejectUnauthorized['"]|\brejectUnauthorized\b)\s*:\s*false\b/g;

function unquoteEnvValue(raw: string): string {
  const trimmed = raw.trim();
  if (trimmed.length >= 2) {
    const first = trimmed[0];
    const last = trimmed[trimmed.length - 1];
    if ((first === '"' && last === '"') || (first === "'" && last === "'")) {
      return trimmed.slice(1, -1);
    }
  }
  return trimmed;
}

interface SqlStatementSpan {
  readonly code: string;
  readonly raw: string;
  readonly startOffset: number;
  readonly endOffset: number;
}

function splitSqlStatements(
  commentMasked: string,
  codeOnlyMasked: string
): SqlStatementSpan[] {
  const statements: SqlStatementSpan[] = [];
  let stmtStart = 0;

  for (let i = 0; i < codeOnlyMasked.length; i++) {
    if (codeOnlyMasked[i] === ';') {
      pushSqlSlice(statements, commentMasked, codeOnlyMasked, stmtStart, i + 1);
      stmtStart = i + 1;
    }
  }

  if (stmtStart < codeOnlyMasked.length) {
    pushSqlSlice(statements, commentMasked, codeOnlyMasked, stmtStart, codeOnlyMasked.length);
  }

  return statements;
}

function pushSqlSlice(
  out: SqlStatementSpan[],
  commentMasked: string,
  codeOnlyMasked: string,
  start: number,
  end: number
): void {
  let trimmedStart = start;
  while (trimmedStart < end && /\s/.test(codeOnlyMasked[trimmedStart])) {
    trimmedStart++;
  }
  if (trimmedStart >= end) {
    return;
  }
  out.push({
    code: codeOnlyMasked.slice(trimmedStart, end),
    raw: commentMasked.slice(trimmedStart, end),
    startOffset: trimmedStart,
    endOffset: end,
  });
}

interface ObjectFrame {
  readonly openIdx: number;
  readonly parts: string[];
}

function collectSameDepthObjectBlocks(
  text: string,
  codeOnlyMasked: string
): Array<{ openIdx: number; closeIdx: number; ownLevelText: string }> {
  const stack: ObjectFrame[] = [];
  const blocks: Array<{ openIdx: number; closeIdx: number; ownLevelText: string }> = [];
  let i = 0;

  while (i < text.length) {
    const ch = text[i];

    if ((ch === "'" || ch === '"' || ch === '`') && codeOnlyMasked[i] === ch) {
      const start = i;
      i++;
      while (i < text.length) {
        if (text[i] === '\\' && i + 1 < text.length) {
          i += 2;
          continue;
        }
        if (text[i] === ch && codeOnlyMasked[i] === ch) {
          i++;
          break;
        }
        i++;
      }
      if (stack.length > 0) {
        stack[stack.length - 1].parts.push(text.slice(start, i));
      }
      continue;
    }

    if (ch === '{' && codeOnlyMasked[i] === '{') {
      stack.push({ openIdx: i, parts: [] });
      i++;
      continue;
    }

    if (ch === '}' && codeOnlyMasked[i] === '}') {
      const frame = stack.pop();
      if (frame) {
        if (stack.length > 0) {
          stack[stack.length - 1].parts.push(' ');
        }
        blocks.push({
          openIdx: frame.openIdx,
          closeIdx: i,
          ownLevelText: frame.parts.join(''),
        });
      }
      i++;
      continue;
    }

    if (stack.length > 0) {
      stack[stack.length - 1].parts.push(ch);
    }
    i++;
  }

  return blocks;
}

function hasNearbyCorsCredentialsOrAuth(windowText: string): boolean {
  return (
    /(?:Access-Control-Allow-Credentials['"`]?\s*(?::|,)\s*(?:true|['"`]true['"`])|\bAccess-Control-Allow-Credentials\s*:\s*true\b)/i.test(
      windowText
    ) ||
    /(?:['"]?key['"]?\s*:\s*['"`]Access-Control-Allow-Credentials['"`]\s*,\s*['"]?value['"]?\s*:\s*(?:true|['"`]true['"`])|['"]?value['"]?\s*:\s*(?:true|['"`]true['"`])\s*,\s*['"]?key['"]?\s*:\s*['"`]Access-Control-Allow-Credentials['"`])/i.test(
      windowText
    ) ||
    /Access-Control-Allow-Headers[^\r\n;]*(?:authorization|cookie|x-auth-token|x-api-key)/i.test(
      windowText
    ) ||
    /(?:['"]?key['"]?\s*:\s*['"`]Access-Control-Allow-Headers['"`]\s*,\s*['"]?value['"]?\s*:\s*['"`][^'"`]*(?:authorization|cookie|x-auth-token|x-api-key)[^'"`]*['"`]|['"]?value['"]?\s*:\s*['"`][^'"`]*(?:authorization|cookie|x-auth-token|x-api-key)[^'"`]*['"`]\s*,\s*['"]?key['"]?\s*:\s*['"`]Access-Control-Allow-Headers['"`])/i.test(
      windowText
    )
  );
}

function findEnclosingBracketWindow(text: string, idx: number, open: string, close: string): string {
  let depth = 0;
  let start = -1;
  for (let i = idx; i >= 0; i--) {
    if (text[i] === close) depth++;
    else if (text[i] === open) {
      if (depth === 0) {
        start = i;
        break;
      }
      depth--;
    }
  }
  if (start === -1) {
    return '';
  }
  const block = extractBalancedBlock(text, start, open, close);
  return block ? block.content : '';
}

function getLineWindow(text: string, offset: number, radiusLines: number): string {
  let start = offset;
  let linesBack = 0;
  while (start > 0 && linesBack < radiusLines) {
    start--;
    if (text[start] === '\n') {
      linesBack++;
    }
  }

  let end = offset;
  let linesFwd = 0;
  while (end < text.length && linesFwd < radiusLines) {
    if (text[end] === '\n') {
      linesFwd++;
    }
    end++;
  }
  return text.slice(start, end);
}

function stripOuterParens(expr: string): string {
  const trimmed = expr.trim();
  const len = trimmed.length;
  if (len < 2 || trimmed.charCodeAt(0) !== 40 || trimmed.charCodeAt(len - 1) !== 41) {
    return trimmed;
  }

  // O(n) time, O(1) memory: walk leading '(' and trailing ')' runs inward,
  // then scan the interior once tracking minimum paren depth.
  let maxPairs = 0;
  let l = 0;
  let r = len - 1;
  let interiorStart = 0;
  let interiorEnd = len;

  while (l < r) {
    while (l < r && trimmed.charCodeAt(l) <= 32) l++;
    while (r > l && trimmed.charCodeAt(r) <= 32) r--;
    if (l < r && trimmed.charCodeAt(l) === 40 && trimmed.charCodeAt(r) === 41) {
      maxPairs++;
      l++;
      r--;
      interiorStart = l;
      interiorEnd = r + 1;
    } else {
      break;
    }
  }

  if (maxPairs === 0) {
    return trimmed;
  }

  let depth = maxPairs;
  let minDepth = maxPairs;
  let templateDepth = 0;
  let inTemplateText = false;
  let i = interiorStart;

  while (i < interiorEnd) {
    const code = trimmed.charCodeAt(i);
    if (inTemplateText) {
      if (code === 92 /* \\ */ && i + 1 < interiorEnd) {
        i += 2;
        continue;
      }
      if (code === 96 /* ` */) {
        inTemplateText = false;
        i++;
        continue;
      }
      if (code === 36 /* $ */ && i + 1 < interiorEnd && trimmed.charCodeAt(i + 1) === 123 /* { */) {
        inTemplateText = false;
        templateDepth++;
        i += 2;
        continue;
      }
      i++;
      continue;
    }

    if (templateDepth > 0) {
      if (code === 123 /* { */) {
        templateDepth++;
      } else if (code === 125 /* } */) {
        templateDepth--;
        inTemplateText = true;
        i++;
        continue;
      }
    }

    if (code === 96 /* ` */) {
      inTemplateText = true;
      i++;
      continue;
    }

    if (code === 39 /* ' */ || code === 34 /* " */) {
      i++;
      while (i < interiorEnd) {
        const sc = trimmed.charCodeAt(i);
        if (sc === 92 && i + 1 < interiorEnd) {
          i += 2;
          continue;
        }
        if (sc === code) {
          i++;
          break;
        }
        i++;
      }
      continue;
    }

    if (code === 47 /* / */ && i + 1 < interiorEnd) {
      const next = trimmed.charCodeAt(i + 1);
      if (next === 47) {
        const nl = trimmed.indexOf('\n', i + 2);
        i = nl === -1 || nl >= interiorEnd ? interiorEnd : nl + 1;
        continue;
      }
      if (next === 42) {
        const cl = trimmed.indexOf('*/', i + 2);
        i = cl === -1 || cl >= interiorEnd ? interiorEnd : cl + 2;
        continue;
      }
    }

    if (code === 40 /* ( */) {
      depth++;
    } else if (code === 41 /* ) */) {
      depth--;
      if (depth < minDepth) {
        minDepth = depth;
        if (minDepth === 0) {
          return trimmed;
        }
      }
    }
    i++;
  }

  if (depth !== maxPairs) {
    return trimmed;
  }

  const stripCount = Math.min(maxPairs, minDepth);
  if (stripCount === 0) {
    return trimmed;
  }

  let left = 0;
  let right = len - 1;
  for (let k = 0; k < stripCount; k++) {
    while (left < right && trimmed.charCodeAt(left) <= 32) left++;
    while (right > left && trimmed.charCodeAt(right) <= 32) right--;
    left++;
    right--;
  }
  while (left <= right && trimmed.charCodeAt(left) <= 32) left++;
  while (right >= left && trimmed.charCodeAt(right) <= 32) right--;

  return trimmed.slice(left, right + 1);
}

function isSanitizedByDomPurify(expr: string): boolean {
  const clean = stripOuterParens(expr);
  const callMatch = DOMPURIFY_CALL_RE.exec(clean);
  if (!callMatch) {
    return false;
  }
  const openParenIdx = clean.indexOf('(', callMatch.index);
  const balanced = extractBalancedBlock(clean, openParenIdx, '(', ')');
  if (!balanced) {
    return false;
  }
  const trailing = clean.slice(balanced.endIndex + 1).trim();
  // Ensure there is no trailing `+ unsafeHtml` outside DOMPurify.sanitize(...)
  return (
    trailing.length === 0 ||
    /^!+$/.test(trailing) ||
    /^as\s+[A-Za-z_$][\w$.<>| ]*$/.test(trailing)
  );
}

function extractJsRhsExpression(text: string, startIdx: number): { expr: string; endOffset: number } {
  let i = startIdx;
  while (i < text.length && (text[i] === ' ' || text[i] === '\t' || text[i] === '\r' || text[i] === '\n')) {
    i++;
  }
  const exprStart = i;
  let parenDepth = 0;
  let bracketDepth = 0;
  let braceDepth = 0;

  while (i < text.length) {
    const ch = text[i];

    if (ch === "'" || ch === '"' || ch === '`') {
      i++;
      while (i < text.length) {
        if (text[i] === '\\' && i + 1 < text.length) {
          i += 2;
          continue;
        }
        if (ch === '`' && text[i] === '$' && text[i + 1] === '{') {
          const block = extractBalancedBlock(text, i + 1, '{', '}');
          if (block) {
            i = block.endIndex + 1;
            continue;
          }
        }
        if (text[i] === ch) {
          i++;
          break;
        }
        i++;
      }
      continue;
    }

    if (ch === '(') parenDepth++;
    else if (ch === ')') {
      if (parenDepth === 0) break;
      parenDepth--;
    } else if (ch === '[') bracketDepth++;
    else if (ch === ']') {
      if (bracketDepth === 0) break;
      bracketDepth--;
    } else if (ch === '{') braceDepth++;
    else if (ch === '}') {
      if (braceDepth === 0) break;
      braceDepth--;
    } else if (parenDepth === 0 && bracketDepth === 0 && braceDepth === 0) {
      if (ch === ';' || ch === ',') {
        break;
      }
      if (ch === '\n' || ch === '\r') {
        const before = text.slice(exprStart, i).trimEnd();
        const endsWithContinuation = /[+?:&|(]$/.test(before);
        let j = i + 1;
        while (j < text.length && /\s/.test(text[j])) j++;
        const nextChar = text[j] ?? '';
        const startsWithContinuation = nextChar === '+' || nextChar === '.' || nextChar === '?' || nextChar === ':';
        if (!endsWithContinuation && !startsWithContinuation) {
          break;
        }
      }
    }

    i++;
  }

  const rawSlice = text.slice(exprStart, i);
  const expr = rawSlice.trim();
  const trimmedTrailingWs = rawSlice.length - rawSlice.trimEnd().length;
  return { expr, endOffset: i - trimmedTrailingWs };
}

function extractHtmlFieldFromObjectBody(objBody: string): string | null {
  // Look for top-level `__html:` or shorthand `__html` inside `{ ... }`
  const entries = splitTopLevelCommaList(objBody);
  for (const entry of entries) {
    const trimmed = entry.trim();
    if (!trimmed) continue;
    const propMatch = /^['"]?__html['"]?\s*:\s*([\s\S]+)$/.exec(trimmed);
    if (propMatch) {
      return propMatch[1].trim();
    }
    if (/^__html$/.test(trimmed)) {
      return '__html';
    }
  }
  return null;
}

function previousWordBefore(text: string, offset: number): string {
  let end = offset - 1;
  while (end >= 0 && /\s/.test(text[end])) {
    end--;
  }
  let start = end;
  while (start >= 0 && /[A-Za-z0-9_$]/.test(text[start])) {
    start--;
  }
  return end >= 0 ? text.slice(start + 1, end + 1) : '';
}

function isRegexReceiverBeforeDot(
  commentMasked: string,
  codeOnlyMasked: string,
  callStartOffset: number
): boolean {
  let dotIdx = callStartOffset - 1;
  while (dotIdx >= 0 && /\s/.test(codeOnlyMasked[dotIdx])) {
    dotIdx--;
  }
  if (dotIdx < 0 || codeOnlyMasked[dotIdx] !== '.') {
    return false;
  }

  let recvEnd = dotIdx - 1;
  while (recvEnd >= 0 && /\s/.test(codeOnlyMasked[recvEnd])) {
    recvEnd--;
  }
  if (recvEnd < 0) {
    return false;
  }

  // Optional chaining `?.`
  if (codeOnlyMasked[recvEnd] === '?') {
    recvEnd--;
    while (recvEnd >= 0 && /\s/.test(codeOnlyMasked[recvEnd])) {
      recvEnd--;
    }
  }

  // Regex literal `/pattern/flags.exec(...)`
  if (codeOnlyMasked[recvEnd] === '/') {
    return true;
  }
  if (/[gimsuydv]/.test(codeOnlyMasked[recvEnd])) {
    let k = recvEnd;
    while (k >= 0 && /[gimsuydv]/.test(codeOnlyMasked[k])) {
      k--;
    }
    if (k >= 0 && codeOnlyMasked[k] === '/') {
      // Confirm `/` in `codeOnlyMasked` is closing a masked regex literal (`/.../`)
      let scan = k - 1;
      while (scan >= 0 && codeOnlyMasked[scan] === ' ') {
        scan--;
      }
      if (scan >= 0 && codeOnlyMasked[scan] === '/') {
        return true;
      }
    }
  }

  // `new RegExp(...).exec(...)`
  if (codeOnlyMasked[recvEnd] === ')') {
    let open = recvEnd - 1;
    let depth = 1;
    while (open >= 0 && depth > 0) {
      if (codeOnlyMasked[open] === ')') depth++;
      else if (codeOnlyMasked[open] === '(') depth--;
      open--;
    }
    const beforeCall = commentMasked.slice(Math.max(0, open - 24), open + 1);
    if (/\bnew\s+RegExp\s*$/.test(beforeCall)) {
      return true;
    }
  }

  let recvStart = recvEnd;
  while (recvStart >= 0 && /[A-Za-z0-9_$]/.test(commentMasked[recvStart])) {
    recvStart--;
  }
  const receiverIdent = commentMasked.slice(recvStart + 1, recvEnd + 1);
  return REGEX_RECEIVER_NAME_RE.test(receiverIdent);
}

function findLatestLocalAssignmentRhs(
  commentMasked: string,
  ident: string,
  beforeOffset: number
): string | null {
  const prefix = commentMasked.slice(0, beforeOffset);
  const escapedIdent = ident.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const assignRe = new RegExp(
    `\\b(?:const|let|var)\\s+${escapedIdent}(?![A-Za-z0-9_$])(?:\\s*:[^=;\\r\\n]+)?\\s*=\\s*`,
    'g'
  );
  let lastRhs: string | null = null;
  for (const m of matchAllSafe(prefix, assignRe)) {
    lastRhs = extractJsRhsExpression(prefix, m.index + m[0].length).expr;
  }
  return lastRhs;
}

function findWeakJwtSecretValue(
  expr: string,
  commentMasked: string,
  beforeOffset: number,
  depth = 0
): { rawLiteral: string; redactToken: string } | null {
  const clean = stripOuterParens(expr);
  const directLit = extractStaticStringLiteral(clean);
  if (directLit !== null && directLit.length > 0) {
    return {
      rawLiteral: directLit,
      redactToken: toSafeRedactToken(clean, directLit),
    };
  }

  // Scan top-level `||` or `??` fallback literals
  let parenDepth = 0;
  let bracketDepth = 0;
  let braceDepth = 0;
  let i = 0;
  while (i < clean.length) {
    const ch = clean[i];
    if (ch === "'" || ch === '"' || ch === '`') {
      i++;
      while (i < clean.length) {
        if (clean[i] === '\\' && i + 1 < clean.length) {
          i += 2;
          continue;
        }
        if (clean[i] === ch) {
          i++;
          break;
        }
        i++;
      }
      continue;
    }
    if (ch === '(') parenDepth++;
    else if (ch === ')') parenDepth = Math.max(0, parenDepth - 1);
    else if (ch === '[') bracketDepth++;
    else if (ch === ']') bracketDepth = Math.max(0, bracketDepth - 1);
    else if (ch === '{') braceDepth++;
    else if (ch === '}') braceDepth = Math.max(0, braceDepth - 1);
    else if (
      parenDepth === 0 &&
      bracketDepth === 0 &&
      braceDepth === 0 &&
      ((ch === '|' && clean[i + 1] === '|') || (ch === '?' && clean[i + 1] === '?'))
    ) {
      const rhs = clean.slice(i + 2).trim();
      const nested = findWeakJwtSecretValue(rhs, commentMasked, beforeOffset, depth + 1);
      if (nested) {
        return nested;
      }
      i += 2;
      continue;
    }
    i++;
  }

  if (depth === 0 && /^[A-Za-z_$][\w$]*$/.test(clean)) {
    const rhs = findLatestLocalAssignmentRhs(commentMasked, clean, beforeOffset);
    if (rhs) {
      return findWeakJwtSecretValue(rhs, commentMasked, beforeOffset, depth + 1);
    }
  }

  return null;
}

function toSafeRedactToken(quotedExpr: string, unquotedVal: string): string {
  // Avoid mangling identifiers like `JWT_SECRET` when the literal is a short generic word
  if (unquotedVal.length >= 10 && !/^[a-z]+$/i.test(unquotedVal)) {
    return unquotedVal;
  }
  const trimmed = quotedExpr.trim();
  if (
    (trimmed.startsWith("'") && trimmed.endsWith("'")) ||
    (trimmed.startsWith('"') && trimmed.endsWith('"')) ||
    (trimmed.startsWith('`') && trimmed.endsWith('`'))
  ) {
    return trimmed;
  }
  return unquotedVal;
}

/** SS-CFG-001: Active .env File Not Excluded in .gitignore */
export const unignoredEnvFileRule: Rule = {
  id: 'SS-CFG-001',
  title: 'Active .env File Not Excluded in .gitignore',
  severity: 'critical',
  category: 'misconfig',
  tier: 'free',
  explanation:
    'An active `.env` file that is not ignored by `.gitignore` can easily be committed to Git, permanently exposing API keys, database URLs, and auth secrets in commit history.',
  fixPromptTemplate:
    'Add `.env` and `.env*.local` (or `.env*` excluding `!.env.example`) to your root `.gitignore`, verify with `git status` and `git rm --cached` if already tracked, and rotate any secrets that were previously committed.',
  evaluate(ctx: RuleContext): RuleMatch[] {
    if (!ctx.file.isEnvFile || ctx.file.isGitIgnored) {
      return [];
    }

    const message = ctx.workspace.hasGitignore
      ? `Active environment file "${ctx.file.relativePath}" is not ignored by .gitignore and risks exposing secrets to Git.`
      : `Active environment file "${ctx.file.relativePath}" exists while no .gitignore file was found in the workspace.`;

    return [
      {
        line: 1,
        column: 1,
        endLine: 1,
        endColumn: Math.max(1, (ctx.file.lines[0]?.length ?? 0) + 1),
        snippet: `${ctx.file.relativePath} (exposed — not ignored by .gitignore)`,
        message,
      },
    ];
  },
};

/** SS-CFG-002: Client-Exposed Secret Env Var */
export const clientExposedEnvVarRule: Rule = {
  id: 'SS-CFG-002',
  title: 'Secret Exposed via Client-Bundled Env Var Prefix',
  severity: 'critical',
  category: 'misconfig',
  tier: 'free',
  explanation:
    'Environment variables prefixed with `NEXT_PUBLIC_` or `VITE_` are statically inlined into browser JavaScript bundles at build time. Using them for secrets, private keys, database credentials, or admin/service_role keys leaks those secrets to every user.',
  fixPromptTemplate:
    'Rename the variable to remove the `NEXT_PUBLIC_` / `VITE_` prefix, access it exclusively from server-side code (Next.js Route Handlers, Server Actions, or backend API routes), and rotate any exposed credential.',
  evaluate(ctx: RuleContext): RuleMatch[] {
    if (isMarkdownDocFile(ctx.file)) {
      return [];
    }

    const masked = getCommentMaskedContent(ctx.file);
    const isEnv = isDotEnvFile(ctx.file);
    const seenLineVar = new Set<string>();
    const matches: RuleMatch[] = [];

    for (const m of matchAllSafe(masked, CLIENT_SECRET_ENV_RE)) {
      const varName = m[1];
      if (NON_SECRET_ENV_SUFFIX_RE.test(varName)) {
        continue;
      }
      const loc = offsetRangeToLocation(ctx.file, m.index, m.index + varName.length);
      const dedupKey = `${loc.line}\0${varName}`;
      if (seenLineVar.has(dedupKey)) {
        continue;
      }
      seenLineVar.add(dedupKey);

      let secretMatches: string[] | undefined;
      if (isEnv) {
        const lineText = masked.split(/\r?\n/)[loc.line - 1] ?? '';
        const assignMatch = DOTENV_ASSIGNMENT_RE.exec(lineText);
        if (assignMatch && assignMatch[1] === varName) {
          const val = unquoteEnvValue(assignMatch[2]);
          if (val.length >= 4 && !val.startsWith('$') && !isPlaceholderSecret(val)) {
            secretMatches = [val];
          }
        }
      }

      matches.push({
        ...loc,
        message: `Client-bundled env var "${varName}" exposes sensitive credentials to browser JavaScript.`,
        secretMatches,
      });
    }

    return matches;
  },
};

/** SS-CFG-003: Wide-Open Firebase Firestore / Realtime DB Security Rules */
export const firebaseOpenRulesRule: Rule = {
  id: 'SS-CFG-003',
  title: 'Wide-Open Firebase Security Rules',
  severity: 'critical',
  category: 'misconfig',
  tier: 'free',
  explanation:
    'Firebase Firestore rules allowing `if true` or Realtime Database rules setting `".read": true` / `".write": true` leave your entire database readable and/or writable by any unauthenticated attacker on the internet.',
  fixPromptTemplate:
    'Replace `if true` and `".read": true` / `".write": true` with strict authentication and ownership checks such as `if request.auth != null && request.auth.uid == userId;` (Firestore) or `"auth != null && auth.uid === $uid"` (Realtime DB).',
  evaluate(ctx: RuleContext): RuleMatch[] {
    if (isMarkdownDocFile(ctx.file)) {
      return [];
    }

    const commentMasked = getCommentMaskedContent(ctx.file);
    const codeOnlyMasked = getCodeOnlyMaskedContent(ctx.file);
    const matches: RuleMatch[] = [];

    for (const m of matchAllSafe(commentMasked, FIRESTORE_ALLOW_TRUE_RE)) {
      // Ensure `allow` is not inside a string literal in JS/TS files
      if (codeOnlyMasked[m.index] !== 'a') {
        continue;
      }
      const loc = offsetRangeToLocation(ctx.file, m.index, m.index + m[0].length);
      matches.push(loc);
    }

    for (const m of matchAllSafe(commentMasked, RTDB_WILDCARD_RE)) {
      const isJsonLike =
        ctx.file.extension === '.json' ||
        ctx.file.extension === '.jsonc' ||
        ctx.file.extension === '.rules';
      if (!isJsonLike) {
        const trueIdx = m.index + m[0].lastIndexOf('true');
        if (codeOnlyMasked[trueIdx] !== 't') {
          continue;
        }
      }
      const loc = offsetRangeToLocation(ctx.file, m.index, m.index + m[0].length);
      matches.push(loc);
    }

    return sortRuleMatches(matches);
  },
};

/** SS-CFG-004: Supabase Row-Level Security Disabled or Permissive Write Policy */
export const supabaseRlsMisconfigRule: Rule = {
  id: 'SS-CFG-004',
  title: 'Supabase Row-Level Security Disabled or Permissive Write Policy',
  severity: 'high',
  category: 'misconfig',
  tier: 'pro',
  explanation:
    'Disabling Row-Level Security (RLS) or creating `FOR ALL` / `INSERT` / `UPDATE` / `DELETE` policies with `USING (true)` or `WITH CHECK (true)` lets anyone with your public Supabase `anon` key read, overwrite, or delete arbitrary rows.',
  fixPromptTemplate:
    'Keep RLS enabled (`ALTER TABLE ... ENABLE ROW LEVEL SECURITY`) and scope write/all policies to `auth.uid()` ownership checks (e.g., `USING (auth.uid() = user_id) WITH CHECK (auth.uid() = user_id)`). Restrict `USING (true)` strictly to intentional `FOR SELECT` public read policies.',
  evaluate(ctx: RuleContext): RuleMatch[] {
    if (isMarkdownDocFile(ctx.file)) {
      return [];
    }

    const commentMasked = getCommentMaskedContent(ctx.file);
    const codeOnlyMasked = getCodeOnlyMaskedContent(ctx.file);
    const matches: RuleMatch[] = [];

    if (!isSqlFile(ctx.file)) {
      for (const m of matchAllSafe(commentMasked, CODE_DISABLE_RLS_RE)) {
        const loc = offsetRangeToLocation(ctx.file, m.index, m.index + m[0].length);
        matches.push(loc);
      }
      return matches;
    }

    const statements = splitSqlStatements(commentMasked, codeOnlyMasked);
    for (const stmt of statements) {
      const disableMatch = SQL_DISABLE_RLS_RE.exec(stmt.code);
      if (disableMatch) {
        const absStart = stmt.startOffset + disableMatch.index;
        const loc = offsetRangeToLocation(
          ctx.file,
          absStart,
          absStart + disableMatch[0].length
        );
        matches.push({
          ...loc,
          message: 'Row-Level Security is explicitly disabled on a table (`DISABLE ROW LEVEL SECURITY`).',
        });
        continue;
      }

      const policyMatch = SQL_CREATE_ALTER_POLICY_RE.exec(stmt.code);
      if (!policyMatch || SQL_RESTRICTIVE_POLICY_RE.test(stmt.code)) {
        continue;
      }

      const forMatch = SQL_POLICY_FOR_RE.exec(stmt.code);
      const command = forMatch ? forMatch[1].toUpperCase() : 'ALL';
      if (command === 'SELECT') {
        continue;
      }

      if (SQL_TRUE_POLICY_EXPR_RE.test(stmt.code)) {
        const absStart = stmt.startOffset + policyMatch.index;
        const loc = offsetRangeToLocation(
          ctx.file,
          absStart,
          stmt.endOffset
        );
        matches.push({
          ...loc,
          message: `Permissive Supabase RLS policy (${forMatch ? `FOR ${command}` : 'omitted FOR -> ALL'}) uses an always-true condition.`,
        });
      }
    }

    return matches;
  },
};

/** SS-CFG-005: Dangerous CORS Wildcard with Credentials or Auth Headers */
export const dangerousCorsRule: Rule = {
  id: 'SS-CFG-005',
  title: 'Dangerous CORS Wildcard with Credentials or Auth Headers',
  severity: 'high',
  category: 'misconfig',
  tier: 'pro',
  explanation:
    'Combining wildcard CORS (`origin: "*"` or `Access-Control-Allow-Origin: *`) with `credentials: true` or authenticated headers breaks origin isolation and enables cross-site data theft or misconfigured credential exposure.',
  fixPromptTemplate:
    'Replace wildcard `*` origin with an explicit allowlist of trusted origins (e.g., `process.env.ALLOWED_ORIGINS?.split(",")`) when `credentials: true` or authentication headers are enabled.',
  evaluate(ctx: RuleContext): RuleMatch[] {
    if (isMarkdownDocFile(ctx.file)) {
      return [];
    }

    const commentMasked = getCommentMaskedContent(ctx.file);
    if (!commentMasked.includes('*')) {
      return [];
    }

    const codeOnlyMasked = getCodeOnlyMaskedContent(ctx.file);
    const matches: RuleMatch[] = [];
    const flaggedLines = new Set<number>();

    const addMatchAt = (startOffset: number, endOffset: number): void => {
      const loc = offsetRangeToLocation(ctx.file, startOffset, endOffset);
      if (flaggedLines.has(loc.line)) {
        return;
      }
      flaggedLines.add(loc.line);
      matches.push(loc);
    };

    // 1. Same-depth `{ ... }` object config blocks (cors({...}), response headers objects, JSON)
    for (const block of collectSameDepthObjectBlocks(commentMasked, codeOnlyMasked)) {
      const originMatch = CORS_ORIGIN_WILDCARD_RE.exec(block.ownLevelText);
      if (
        originMatch &&
        (CORS_CREDENTIALS_TRUE_RE.test(block.ownLevelText) ||
          CORS_ALLOWED_AUTH_HEADERS_RE.test(block.ownLevelText))
      ) {
        const rawBlock = commentMasked.slice(block.openIdx, block.closeIdx + 1);
        const relOrigin = /(?:^|[,{\s])(['"]?origin['"]?\s*:)/i.exec(rawBlock);
        const offset = relOrigin
          ? block.openIdx + relOrigin.index + (relOrigin[0].length - relOrigin[1].length)
          : block.openIdx;
        addMatchAt(offset, block.closeIdx + 1);
        continue;
      }

      const headerOriginMatch = HEADER_ALLOW_ORIGIN_PROP_RE.exec(block.ownLevelText);
      if (
        headerOriginMatch &&
        (HEADER_ALLOW_CREDENTIALS_PROP_RE.test(block.ownLevelText) ||
          CORS_ALLOWED_AUTH_HEADERS_RE.test(block.ownLevelText))
      ) {
        const rawBlock = commentMasked.slice(block.openIdx, block.closeIdx + 1);
        const relProp = /['"]Access-Control-Allow-Origin['"]\s*:/i.exec(rawBlock);
        const offset = relProp ? block.openIdx + relProp.index : block.openIdx;
        addMatchAt(offset, block.closeIdx + 1);
      }
    }

    // 2. Next.js / Vercel `headers: [{ key: 'Access-Control-Allow-Origin', value: '*' }, ...]` arrays
    for (const m of matchAllSafe(commentMasked, NEXT_HEADER_ALLOW_ORIGIN_RE)) {
      if (codeOnlyMasked[m.index] !== '{') {
        continue;
      }
      const enclosingArray = findEnclosingBracketWindow(commentMasked, m.index, '[', ']');
      if (enclosingArray && hasNearbyCorsCredentialsOrAuth(enclosingArray)) {
        addMatchAt(m.index, m.index + m[0].length);
      }
    }

    // 3. Express / Node / Fetch `setHeader`, `header`, `headers.set`, `headers.append`
    for (const m of matchAllSafe(commentMasked, SET_HEADER_ALLOW_ORIGIN_RE)) {
      if (codeOnlyMasked[m.index] !== '.') {
        continue;
      }
      const enclosingBlock = findEnclosingBracketWindow(commentMasked, m.index, '{', '}');
      const windowText = enclosingBlock || getLineWindow(commentMasked, m.index, 15);
      if (hasNearbyCorsCredentialsOrAuth(windowText)) {
        addMatchAt(m.index, m.index + m[0].length);
      }
    }

    // 4. Raw HTTP/YAML header configuration lines
    for (const m of matchAllSafe(commentMasked, RAW_HEADER_ALLOW_ORIGIN_RE)) {
      if (codeOnlyMasked[m.index] === ' ') {
        continue;
      }
      const windowText = getLineWindow(commentMasked, m.index, 12);
      if (hasNearbyCorsCredentialsOrAuth(windowText)) {
        addMatchAt(m.index, m.index + m[0].length);
      }
    }

    return sortRuleMatches(matches);
  },
};

/** SS-CFG-006: Dynamic XSS Sink (dangerouslySetInnerHTML / .innerHTML) */
export const dynamicXssSinkRule: Rule = {
  id: 'SS-CFG-006',
  title: 'Dynamic Unsanitized XSS Sink',
  severity: 'high',
  category: 'misconfig',
  tier: 'free',
  explanation:
    'Passing dynamic or unescaped HTML into `dangerouslySetInnerHTML` or `.innerHTML =` enables Stored or Reflected Cross-Site Scripting (XSS), letting attackers steal session tokens or act as the victim.',
  fixPromptTemplate:
    'Render plain text via JSX children or `.textContent` instead of raw HTML. If HTML rendering is strictly required, sanitize the value right before rendering with `DOMPurify.sanitize(html)`.',
  evaluate(ctx: RuleContext): RuleMatch[] {
    if (isMarkdownDocFile(ctx.file)) {
      return [];
    }

    const commentMasked = getCommentMaskedContent(ctx.file);
    const codeOnlyMasked = getCodeOnlyMaskedContent(ctx.file);
    const matches: RuleMatch[] = [];

    // 1. React `dangerouslySetInnerHTML={{ __html: ... }}`
    for (const m of matchAllSafe(codeOnlyMasked, DANGEROUSLY_SET_HTML_RE)) {
      const openBraceIdx = m.index + m[0].length - 1;
      const outerBlock = extractBalancedBlock(commentMasked, openBraceIdx, '{', '}');
      if (!outerBlock) {
        continue;
      }

      const trimmedOuter = outerBlock.content.trim();
      let isSafe = false;

      if (trimmedOuter.startsWith('{') && trimmedOuter.endsWith('}')) {
        const innerObj = extractBalancedBlock(trimmedOuter, 0, '{', '}');
        if (innerObj) {
          const htmlExpr = extractHtmlFieldFromObjectBody(innerObj.content);
          if (
            htmlExpr !== null &&
            (extractStaticStringLiteral(htmlExpr) !== null || isSanitizedByDomPurify(htmlExpr))
          ) {
            isSafe = true;
          }
        }
      } else if (isSanitizedByDomPurify(trimmedOuter)) {
        isSafe = true;
      }

      if (!isSafe) {
        const loc = offsetRangeToLocation(ctx.file, m.index, outerBlock.endIndex + 1);
        matches.push(loc);
      }
    }

    // 2. DOM `.innerHTML = <expr>` / `.innerHTML += <expr>`
    for (const m of matchAllSafe(codeOnlyMasked, INNER_HTML_ASSIGN_RE)) {
      const rhsStart = m.index + m[0].length;
      const { expr: rhs, endOffset } = extractJsRhsExpression(commentMasked, rhsStart);
      if (!rhs) {
        continue;
      }
      if (extractStaticStringLiteral(rhs) !== null || isSanitizedByDomPurify(rhs)) {
        continue;
      }
      const loc = offsetRangeToLocation(ctx.file, m.index, endOffset);
      matches.push(loc);
    }

    return sortRuleMatches(matches);
  },
};

function isMethodDefinition(text: string, callStartOffset: number, openParenIdx: number): boolean {
  const prevChar = prevNonWhitespaceChar(text, callStartOffset);
  if (prevChar !== '{' && prevChar !== ',' && prevChar !== ';' && prevChar !== '}') {
    // Could still be a class method right after newline or access modifier
    const prevWord = previousWordBefore(text, callStartOffset);
    if (
      prevWord !== 'public' &&
      prevWord !== 'private' &&
      prevWord !== 'protected' &&
      prevWord !== 'static' &&
      prevWord !== 'async' &&
      prevWord !== 'override' &&
      prevWord !== 'abstract'
    ) {
      // Check if line starts directly with optional whitespace + ident(
      let lineStart = callStartOffset;
      while (lineStart > 0 && text[lineStart - 1] !== '\n') {
        lineStart--;
      }
      const prefixOnLine = text.slice(lineStart, callStartOffset).trim();
      if (prefixOnLine.length > 0) {
        return false;
      }
    }
  }
  const argsBlock = extractBalancedBlock(text, openParenIdx, '(', ')');
  if (!argsBlock) {
    return false;
  }
  let afterIdx = argsBlock.endIndex + 1;
  while (afterIdx < text.length && /\s/.test(text[afterIdx])) {
    afterIdx++;
  }
  if (text[afterIdx] === '{') {
    return true;
  }
  // TypeScript return type annotation before method body: `eval(x): string {`
  if (text[afterIdx] === ':') {
    const rest = text.slice(afterIdx + 1, Math.min(text.length, afterIdx + 120));
    if (/^[^{;\r\n]+\{/.test(rest)) {
      return true;
    }
  }
  return false;
}

/** SS-CFG-007: Arbitrary Code Execution via eval() or new Function() */
export const arbitraryCodeExecutionRule: Rule = {
  id: 'SS-CFG-007',
  title: 'Arbitrary Code Execution via eval() or new Function()',
  severity: 'high',
  category: 'misconfig',
  tier: 'free',
  explanation:
    'Calling `eval()` or `new Function()` compiles and runs strings as executable code, creating critical Remote Code Execution (RCE) or XSS risks whenever untrusted input can reach the expression.',
  fixPromptTemplate:
    'Replace `eval()` / `new Function()` with `JSON.parse()` for structured data, a lookup table/switch for dynamic dispatch, or a dedicated safe expression evaluator.',
  evaluate(ctx: RuleContext): RuleMatch[] {
    if (isMarkdownDocFile(ctx.file)) {
      return [];
    }

    const codeOnlyMasked = getCodeOnlyMaskedContent(ctx.file);
    const matches: RuleMatch[] = [];

    for (const m of matchAllSafe(codeOnlyMasked, EVAL_CALL_RE)) {
      if (prevNonWhitespaceChar(codeOnlyMasked, m.index) === '.') {
        continue;
      }
      const prevWord = previousWordBefore(codeOnlyMasked, m.index);
      if (prevWord === 'function' || prevWord === 'def') {
        continue;
      }
      const openParenIdx = m.index + m[0].length - 1;
      if (isMethodDefinition(codeOnlyMasked, m.index, openParenIdx)) {
        continue;
      }
      const loc = offsetRangeToLocation(ctx.file, m.index, m.index + m[0].length);
      matches.push(loc);
    }

    for (const m of matchAllSafe(codeOnlyMasked, NEW_FUNCTION_RE)) {
      const loc = offsetRangeToLocation(ctx.file, m.index, m.index + m[0].length);
      matches.push(loc);
    }

    return sortRuleMatches(matches);
  },
};

/** SS-CFG-008: OS Command Injection Risk in exec / execSync */
export const commandInjectionRule: Rule = {
  id: 'SS-CFG-008',
  title: 'OS Command Injection Risk in exec / execSync',
  severity: 'critical',
  category: 'misconfig',
  tier: 'pro',
  explanation:
    'Passing template-interpolated (`${...}`) or concatenated (`+`) strings into `exec()` or `execSync()` invokes a shell and allows attackers to inject arbitrary OS commands via metacharacters (`;`, `&&`, `|`, `` ` ``).',
  fixPromptTemplate:
    'Switch from `exec` / `execSync` to `execFile` / `execFileSync` or `spawn` / `spawnSync` with an argument array (and `shell: false`), and strictly validate any user-supplied inputs against an allowlist.',
  evaluate(ctx: RuleContext): RuleMatch[] {
    if (isMarkdownDocFile(ctx.file)) {
      return [];
    }

    const commentMasked = getCommentMaskedContent(ctx.file);
    const codeOnlyMasked = getCodeOnlyMaskedContent(ctx.file);
    const matches: RuleMatch[] = [];

    for (const m of matchAllSafe(codeOnlyMasked, EXEC_CALL_RE)) {
      const fnName = m[1];
      const prevWord = previousWordBefore(codeOnlyMasked, m.index);
      if (prevWord === 'function' || prevWord === 'def') {
        continue;
      }
      if (fnName === 'exec' && isRegexReceiverBeforeDot(commentMasked, codeOnlyMasked, m.index)) {
        continue;
      }

      const openParenIdx = m.index + m[0].length - 1;
      const argsBlock = extractBalancedBlock(commentMasked, openParenIdx, '(', ')');
      if (!argsBlock) {
        continue;
      }

      const args = splitTopLevelCommaList(argsBlock.content);
      const firstArg = args[0]?.trim() ?? '';
      if (!firstArg) {
        continue;
      }

      let isDynamic = hasDynamicTemplateOrConcat(firstArg);
      if (!isDynamic && /^[A-Za-z_$][\w$]*$/.test(firstArg)) {
        const rhs = findLatestLocalAssignmentRhs(commentMasked, firstArg, m.index);
        if (rhs && hasDynamicTemplateOrConcat(rhs)) {
          isDynamic = true;
        }
      }

      if (isDynamic) {
        const loc = offsetRangeToLocation(ctx.file, m.index, argsBlock.endIndex + 1);
        matches.push(loc);
      }
    }

    return matches;
  },
};

/** SS-CFG-009: Hardcoded or Weak Fallback JWT Secret */
export const weakJwtSecretRule: Rule = {
  id: 'SS-CFG-009',
  title: 'Hardcoded or Weak Fallback JWT Secret',
  severity: 'high',
  category: 'misconfig',
  tier: 'pro',
  explanation:
    'Signing JWTs with a hardcoded string or a `|| "secret"` / `?? "secret"` fallback allows anyone who reads the code or guesses the fallback to forge valid authentication tokens for any user.',
  fixPromptTemplate:
    'Require `process.env.JWT_SECRET` without any hardcoded fallback literal, fail fast on startup if the env var is missing, and use a high-entropy secret (>= 32 random bytes).',
  evaluate(ctx: RuleContext): RuleMatch[] {
    if (isMarkdownDocFile(ctx.file)) {
      return [];
    }

    const commentMasked = getCommentMaskedContent(ctx.file);
    const codeOnlyMasked = getCodeOnlyMaskedContent(ctx.file);
    const matches: RuleMatch[] = [];

    for (const m of matchAllSafe(codeOnlyMasked, JWT_SIGN_RE)) {
      const openParenIdx = m.index + m[0].length - 1;
      const argsBlock = extractBalancedBlock(commentMasked, openParenIdx, '(', ')');
      if (!argsBlock) {
        continue;
      }

      const args = splitTopLevelCommaList(argsBlock.content);
      const secretExpr = args[1]?.trim();
      if (!secretExpr) {
        continue;
      }

      const weak = findWeakJwtSecretValue(secretExpr, commentMasked, m.index);
      if (!weak) {
        continue;
      }

      const loc = offsetRangeToLocation(ctx.file, m.index, argsBlock.endIndex + 1);
      matches.push({
        ...loc,
        secretMatches: [weak.redactToken],
      });
    }

    return matches;
  },
};

/** SS-CFG-010: Disabled TLS Certificate Verification */
export const disabledTlsVerificationRule: Rule = {
  id: 'SS-CFG-010',
  title: 'Disabled TLS Certificate Verification',
  severity: 'medium',
  category: 'misconfig',
  tier: 'pro',
  explanation:
    'Setting `NODE_TLS_REJECT_UNAUTHORIZED = "0"` or `rejectUnauthorized: false` disables SSL/TLS certificate validation, exposing outbound API and database connections to Man-in-the-Middle (MitM) interception.',
  fixPromptTemplate:
    'Remove `NODE_TLS_REJECT_UNAUTHORIZED = "0"` and `rejectUnauthorized: false` (or set `rejectUnauthorized: true`). Provide the proper CA certificate bundle via `NODE_EXTRA_CA_CERTS` or `ca` if connecting to a private cert.',
  evaluate(ctx: RuleContext): RuleMatch[] {
    if (isMarkdownDocFile(ctx.file)) {
      return [];
    }

    const commentMasked = getCommentMaskedContent(ctx.file);
    const codeOnlyMasked = getCodeOnlyMaskedContent(ctx.file);
    const matches: RuleMatch[] = [];
    const flaggedLines = new Set<number>();

    const addMatchAt = (start: number, end: number): void => {
      const loc = offsetRangeToLocation(ctx.file, start, end);
      if (flaggedLines.has(loc.line)) {
        return;
      }
      flaggedLines.add(loc.line);
      matches.push(loc);
    };

    if (isDotEnvFile(ctx.file)) {
      for (const m of matchAllSafe(commentMasked, ENV_TLS_DISABLE_RE)) {
        addMatchAt(m.index, m.index + m[0].length);
      }
      return matches;
    }

    for (const m of matchAllSafe(commentMasked, CODE_TLS_DISABLE_RE)) {
      const sepMatch = /[=:]/.exec(m[0]);
      if (!sepMatch) {
        continue;
      }
      // Ensure `=`/`:` is real syntax outside a string literal
      if (codeOnlyMasked[m.index + sepMatch.index] === ' ') {
        continue;
      }
      addMatchAt(m.index, m.index + m[0].length);
    }

    for (const m of matchAllSafe(commentMasked, PROCESS_ENV_BRACKET_TLS_RE)) {
      const eqIdx = m[0].lastIndexOf('=');
      if (eqIdx === -1 || codeOnlyMasked[m.index + eqIdx] === ' ') {
        continue;
      }
      addMatchAt(m.index, m.index + m[0].length);
    }

    for (const m of matchAllSafe(commentMasked, REJECT_UNAUTH_FALSE_RE)) {
      const falseIdx = m.index + m[0].lastIndexOf('false');
      if (codeOnlyMasked[falseIdx] !== 'f') {
        continue;
      }
      addMatchAt(m.index, m.index + m[0].length);
    }

    return sortRuleMatches(matches);
  },
};

/** All ShipSafe security misconfiguration rules (`SS-CFG-001`..`SS-CFG-010`). */
export const MISCONFIG_RULES: readonly Rule[] = [
  unignoredEnvFileRule,
  clientExposedEnvVarRule,
  firebaseOpenRulesRule,
  supabaseRlsMisconfigRule,
  dangerousCorsRule,
  dynamicXssSinkRule,
  arbitraryCodeExecutionRule,
  commandInjectionRule,
  weakJwtSecretRule,
  disabledTlsVerificationRule,
];
