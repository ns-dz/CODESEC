import type { SeverityLevel, SupportedLanguage } from './types';

export function normalizeLineEndings(code: string): string {
  return code.replace(/\r\n/g, '\n').replace(/\r/g, '\n');
}

export function levenshtein(a: string, b: string): number {
  const s = a;
  const t = b;
  const m = s.length;
  const n = t.length;
  if (m === 0) return n;
  if (n === 0) return m;
  if (Math.abs(m - n) > 3) return Math.abs(m - n);

  const dp: number[] = Array.from({ length: n + 1 }, (_, i) => i);
  for (let i = 1; i <= m; i++) {
    let prev = dp[0];
    dp[0] = i;
    for (let j = 1; j <= n; j++) {
      const temp = dp[j];
      const cost = s[i - 1] === t[j - 1] ? 0 : 1;
      dp[j] = Math.min(dp[j] + 1, dp[j - 1] + 1, prev + cost);
      prev = temp;
    }
  }
  return dp[n];
}

/** Find closest known symbol within Levenshtein distance <= maxDist */
export function findClosestBuiltin(
  name: string,
  candidates: readonly string[],
  maxDist = 2
): { candidate: string; distance: number } | null {
  if (name.length < 2) return null;
  let best: { candidate: string; distance: number } | null = null;
  for (const cand of candidates) {
    if (cand === name) return null;
    // Avoid noisy matches for very short identifiers
    if (name.length <= 2 && Math.abs(cand.length - name.length) > 1) continue;
    const dist = levenshtein(name, cand);
    if (dist > 0 && dist <= maxDist) {
      // Ensure relative similarity is reasonable (avoid matching 3-letter var to 5-letter builtin carelessly)
      const maxAllowed = cand.length <= 3 ? 1 : maxDist;
      if (dist <= maxAllowed) {
        if (
          !best ||
          dist < best.distance ||
          (dist === best.distance && cand.length < best.candidate.length)
        ) {
          best = { candidate: cand, distance: dist };
        }
      }
    }
  }
  return best;
}

export function scoreToSeverity(score: number): SeverityLevel {
  if (score >= 85) return 'critical';
  if (score >= 65) return 'high';
  if (score >= 40) return 'medium';
  if (score >= 15) return 'low';
  return 'info';
}

export function escapeHtml(str: string): string {
  return str
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export function escapeRegExp(str: string): string {
  return str.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

/**
 * Strips comments (and optionally string literal interiors) by replacing characters
 * with spaces while preserving line numbers and column positions.
 */
export function maskCommentsAndStrings(
  code: string,
  language: SupportedLanguage
): { maskedCode: string; noCommentCode: string } {
  const len = code.length;
  const masked: string[] = new Array(len);
  const noComment: string[] = new Array(len);
  let i = 0;

  while (i < len) {
    const ch = code[i];
    const next = code[i + 1];

    // Newline always preserved
    if (ch === '\n') {
      masked[i] = '\n';
      noComment[i] = '\n';
      i++;
      continue;
    }

    if (language === 'python') {
      // Single-line comment
      if (ch === '#') {
        while (i < len && code[i] !== '\n') {
          masked[i] = ' ';
          noComment[i] = ' ';
          i++;
        }
        continue;
      }
      // Triple-quoted strings
      if (
        (ch === '"' && code[i + 1] === '"' && code[i + 2] === '"') ||
        (ch === "'" && code[i + 1] === "'" && code[i + 2] === "'")
      ) {
        const quote = ch;
        for (let k = 0; k < 3; k++) {
          masked[i + k] = quote;
          noComment[i + k] = quote;
        }
        i += 3;
        while (i < len) {
          if (code[i] === '\n') {
            masked[i] = '\n';
            noComment[i] = '\n';
            i++;
          } else if (code[i] === '\\' && i + 1 < len) {
            masked[i] = ' ';
            noComment[i] = code[i];
            if (code[i + 1] === '\n') {
              masked[i + 1] = '\n';
              noComment[i + 1] = '\n';
            } else {
              masked[i + 1] = ' ';
              noComment[i + 1] = code[i + 1];
            }
            i += 2;
          } else if (code[i] === quote && code[i + 1] === quote && code[i + 2] === quote) {
            for (let k = 0; k < 3; k++) {
              masked[i + k] = quote;
              noComment[i + k] = quote;
            }
            i += 3;
            break;
          } else {
            masked[i] = ' ';
            noComment[i] = code[i];
            i++;
          }
        }
        continue;
      }
      // Single/double quoted strings
      if (ch === '"' || ch === "'") {
        const quote = ch;
        masked[i] = quote;
        noComment[i] = quote;
        i++;
        while (i < len && code[i] !== '\n') {
          if (code[i] === '\\' && i + 1 < len && code[i + 1] !== '\n') {
            masked[i] = ' ';
            masked[i + 1] = ' ';
            noComment[i] = code[i];
            noComment[i + 1] = code[i + 1];
            i += 2;
          } else if (code[i] === quote) {
            masked[i] = quote;
            noComment[i] = quote;
            i++;
            break;
          } else {
            masked[i] = ' ';
            noComment[i] = code[i];
            i++;
          }
        }
        continue;
      }
    } else {
      // JS / C / C++
      // Line comment
      if (ch === '/' && next === '/') {
        while (i < len && code[i] !== '\n') {
          masked[i] = ' ';
          noComment[i] = ' ';
          i++;
        }
        continue;
      }
      // Block comment
      if (ch === '/' && next === '*') {
        masked[i] = ' ';
        masked[i + 1] = ' ';
        noComment[i] = ' ';
        noComment[i + 1] = ' ';
        i += 2;
        while (i < len) {
          if (code[i] === '\n') {
            masked[i] = '\n';
            noComment[i] = '\n';
            i++;
          } else if (code[i] === '*' && code[i + 1] === '/') {
            masked[i] = ' ';
            masked[i + 1] = ' ';
            noComment[i] = ' ';
            noComment[i + 1] = ' ';
            i += 2;
            break;
          } else {
            masked[i] = ' ';
            noComment[i] = ' ';
            i++;
          }
        }
        continue;
      }
      // String or char literal (and JS template literal)
      if (ch === '"' || ch === "'" || (language === 'javascript' && ch === '`')) {
        const quote = ch;
        masked[i] = quote;
        noComment[i] = quote;
        i++;
        while (i < len) {
          if (code[i] === '\n') {
            masked[i] = '\n';
            noComment[i] = '\n';
            i++;
            if (quote !== '`') break;
          } else if (code[i] === '\\' && i + 1 < len) {
            if (code[i + 1] === '\n') {
              masked[i] = ' ';
              masked[i + 1] = '\n';
              noComment[i] = code[i];
              noComment[i + 1] = '\n';
            } else {
              masked[i] = ' ';
              masked[i + 1] = ' ';
              noComment[i] = code[i];
              noComment[i + 1] = code[i + 1];
            }
            i += 2;
          } else if (code[i] === quote) {
            masked[i] = quote;
            noComment[i] = quote;
            i++;
            break;
          } else {
            masked[i] = ' ';
            noComment[i] = code[i];
            i++;
          }
        }
        continue;
      }
    }

    masked[i] = ch;
    noComment[i] = ch;
    i++;
  }

  return {
    maskedCode: masked.join(''),
    noCommentCode: noComment.join(''),
  };
}

export function getContextLines(
  lines: string[],
  lineNumber: number,
  radius = 5
): string {
  const start = Math.max(0, lineNumber - 1 - radius);
  const end = Math.min(lines.length, lineNumber + radius);
  return lines
    .slice(start, end)
    .map((l, idx) => `${start + idx + 1}: ${l}`)
    .join('\n');
}

export function isNonEmptyCodeLine(line: string | undefined): boolean {
  return !!line && line.trim().length > 0;
}
