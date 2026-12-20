import type { RuleContext, RuleMatch, SeverityLevel } from '../types';

export function makeRegexMatches(
  ctx: RuleContext,
  regex: RegExp,
  options: {
    useNoCommentLines?: boolean;
    score: number;
    severity: SeverityLevel;
    confidence?: 'high' | 'medium' | 'low';
    impact_ar: string;
    exploitability?: 'high' | 'medium' | 'low';
    exposure?: 'direct' | 'indirect' | 'local';
    exploitScenario?: (line: string, match: RegExpExecArray) => string | undefined;
    transformAfter: (origLine: string, match: RegExpExecArray) => string;
    symbolFrom?: (match: RegExpExecArray) => string | undefined;
    detailFrom?: (match: RegExpExecArray) => string | undefined;
    filter?: (origLine: string, match: RegExpExecArray, lineIndex: number) => boolean;
  }
): RuleMatch[] {
  const sourceLines = options.useNoCommentLines
    ? ctx.parsed.noCommentLines
    : ctx.parsed.maskedLines;
  const results: RuleMatch[] = [];
  const flags = regex.flags.includes('g') ? regex.flags : regex.flags + 'g';

  for (let i = 0; i < sourceLines.length; i++) {
    const scanLine = sourceLines[i];
    const origLine = ctx.parsed.lines[i] ?? '';
    if (!scanLine.trim()) continue;
    const re = new RegExp(regex.source, flags);
    let m: RegExpExecArray | null;
    while ((m = re.exec(scanLine)) !== null) {
      if (options.filter && !options.filter(origLine, m, i)) {
        if (m[0].length === 0) break;
        continue;
      }
      const afterCode = options.transformAfter(origLine, m);
      results.push({
        line: i + 1,
        column: (m.index ?? 0) + 1,
        codeLine: origLine,
        symbol: options.symbolFrom?.(m),
        detail: options.detailFrom?.(m),
        beforeCode: origLine,
        afterCode,
        severityScore: options.score,
        severity: options.severity,
        confidence: options.confidence ?? 'high',
        impact_ar: options.impact_ar,
        exploitability: options.exploitability,
        exposure: options.exposure,
        exploitScenario_ar: options.exploitScenario?.(origLine, m),
      });
      // One match per rule per line to avoid duplicate noise
      break;
    }
  }
  return results;
}
