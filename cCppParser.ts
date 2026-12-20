import {
  C_BUILTINS,
  C_KEYWORDS,
  CPP_BUILTINS,
  CPP_KEYWORDS,
} from '../builtins';
import type {
  ParsedFileInfo,
  ParsedScopeInfo,
  SyntaxIssue,
} from '../types';
import { maskCommentsAndStrings, normalizeLineEndings } from '../utils';

const C_TAINT_SOURCES =
  /\b(?:argv\b|getenv\s*\(|scanf\s*\(|fgets\s*\(|gets\s*\(|recv\s*\(|read\s*\(|std::cin\s*>>|cin\s*>>|std::getline\s*\()/;

export function parseCCpp(
  rawContent: string,
  language: 'c' | 'cpp'
): ParsedFileInfo {
  const code = normalizeLineEndings(rawContent);
  const lines = code.split('\n');
  const { maskedCode, noCommentCode } = maskCommentsAndStrings(code, language);
  const maskedLines = maskedCode.split('\n');
  const noCommentLines = noCommentCode.split('\n');

  const builtins = new Set(language === 'cpp' ? CPP_BUILTINS : C_BUILTINS);
  const keywords = new Set(language === 'cpp' ? CPP_KEYWORDS : C_KEYWORDS);

  const syntaxIssues: SyntaxIssue[] = [];

  // 1. Unclosed string quotes
  for (let i = 0; i < noCommentLines.length; i++) {
    const line = noCommentLines[i];
    if (line.trim().startsWith('#')) continue;
    let j = 0;
    while (j < line.length) {
      const ch = line[j];
      if (ch === '"' || ch === "'") {
        // Ignore C++ raw string literals R"(...)"
        if (language === 'cpp' && ch === '"' && line[j - 1] === 'R') {
          break;
        }
        let closed = false;
        j++;
        while (j < line.length) {
          if (line[j] === '\\') {
            j += 2;
            continue;
          }
          if (line[j] === ch) {
            closed = true;
            j++;
            break;
          }
          j++;
        }
        if (!closed && !line.trimEnd().endsWith('\\')) {
          syntaxIssues.push({
            line: i + 1,
            column: j + 1,
            subType: 'unclosed_quote',
            expectedChar: ch,
            message_ar: `علامة اقتباس (${ch}) غير مغلقة في السطر ${i + 1}.`,
            rawMessage: `missing terminating ${ch} character`,
            codeLine: lines[i],
            suggestedAfter: lines[i].trimEnd() + ch,
          });
        }
        continue;
      }
      j++;
    }
  }

  // 2. Brace/Paren/Bracket balance
  const stack: Array<{ ch: string; line: number; col: number }> = [];
  const pairs: Record<string, string> = { '(': ')', '[': ']', '{': '}' };
  const closeToOpen: Record<string, string> = { ')': '(', ']': '[', '}': '{' };

  for (let i = 0; i < maskedLines.length; i++) {
    const line = maskedLines[i];
    if (line.trim().startsWith('#')) continue;
    for (let j = 0; j < line.length; j++) {
      const ch = line[j];
      if (ch === '(' || ch === '[' || ch === '{') {
        stack.push({ ch, line: i + 1, col: j + 1 });
      } else if (ch === ')' || ch === ']' || ch === '}') {
        const top = stack[stack.length - 1];
        if (top && top.ch === closeToOpen[ch]) {
          stack.pop();
        } else {
          syntaxIssues.push({
            line: i + 1,
            column: j + 1,
            subType:
              ch === ')'
                ? 'unclosed_paren'
                : ch === ']'
                ? 'unclosed_bracket'
                : 'unclosed_brace',
            message_ar: `قوس إغلاق غير مطابق '${ch}' في السطر ${i + 1}.`,
            rawMessage: `expected declaration or statement before '${ch}'`,
            codeLine: lines[i],
            suggestedAfter: lines[i].slice(0, j) + lines[i].slice(j + 1),
          });
        }
      }
    }
  }
  for (const unclosed of stack) {
    const expected = pairs[unclosed.ch];
    const lineStr = lines[unclosed.line - 1] ?? '';
    const subType =
      unclosed.ch === '('
        ? 'unclosed_paren'
        : unclosed.ch === '['
        ? 'unclosed_bracket'
        : 'unclosed_brace';
    const label =
      unclosed.ch === '('
        ? 'قوس دائري'
        : unclosed.ch === '['
        ? 'قوس مربع'
        : 'قوس معقوف';
    syntaxIssues.push({
      line: unclosed.line,
      column: unclosed.col,
      subType,
      expectedChar: expected,
      message_ar: `${label} '${unclosed.ch}' مفتوح بدون إغلاق '${expected}'.`,
      rawMessage: `missing terminating '${expected}'`,
      codeLine: lineStr,
      suggestedAfter: lineStr.trimEnd() + expected,
    });
  }

  // 3. Obvious missing semicolon on standalone statements (return/break/continue/call/assign)
  for (let i = 0; i < maskedLines.length; i++) {
    const trimmed = maskedLines[i].trim();
    if (!trimmed) continue;
    if (trimmed.startsWith('#')) continue;
    if (/[;{}:\,]$/.test(trimmed)) continue;
    if (trimmed.endsWith('\\')) continue;
    if (/^(?:if|else|for|while|switch|case|default|struct|class|enum|namespace|public|private|protected|template|try|catch)\b/.test(trimmed)) {
      continue;
    }
    const nextTrimmed = (maskedLines[i + 1] ?? '').trim();
    if (nextTrimmed.startsWith('{') || nextTrimmed.startsWith(';')) continue;
    // Flag lines ending in `)` after return/printf/cout/var=val
    const looksLikeStmt =
      /^(?:return\b|break$|continue$|delete(?:\[\])?\s+\w+|free\s*\([^;]*\)|printf\s*\([^;]*\)|fprintf\s*\([^;]*\)|puts\s*\([^;]*\)|std::cout\s*<<.+|cout\s*<<.+)$/.test(
        trimmed
      );
    // Avoid multi-line calls where next line starts with `<<`, `.`, `->`, `+`, `&&`, `||`
    const continuesNext =
      /^(?:<<|>>|\.|->|\+|-|\*|\/|&&|\|\||\?|:|\))/.test(nextTrimmed);
    if (looksLikeStmt && !continuesNext) {
      syntaxIssues.push({
        line: i + 1,
        column: lines[i].trimEnd().length + 1,
        subType: 'missing_semicolon',
        expectedChar: ';',
        message_ar: `فاصلة منقوطة ';' ناقصة في نهاية السطر ${i + 1}.`,
        rawMessage: "expected ';' before next statement",
        codeLine: lines[i],
        suggestedAfter: lines[i].trimEnd() + ';',
      });
    }
  }

  // 4. Scope / declarations / calls extraction
  const scope: ParsedScopeInfo = {
    definedNames: new Set<string>(),
    usedNames: new Map<string, number[]>(),
    calledNames: [],
    importedNames: [],
    assignedVars: [],
    shadowedNames: [],
    undeclaredNames: [],
  };
  const taintedVars = new Set<string>();

  for (let i = 0; i < maskedLines.length; i++) {
    const line = maskedLines[i];
    const lineNum = i + 1;
    if (!line.trim() || line.trim().startsWith('#')) continue;

    // Function definitions
    const fnMatch = line.match(
      /^\s*(?:[\w:*&<>]+\s+)+([a-zA-Z_]\w*)\s*\(([^)]*)\)\s*(?:const\s*)?(?:noexcept\s*)?(?:\{|$)/
    );
    if (fnMatch && !keywords.has(fnMatch[1])) {
      scope.definedNames.add(fnMatch[1]);
      for (const p of fnMatch[2].split(',')) {
        const pm = p.trim().match(/([a-zA-Z_]\w*)\s*(?:\[.*\])?\s*$/);
        if (pm && !keywords.has(pm[1])) scope.definedNames.add(pm[1]);
      }
    }

    // Variable declarations
    const declRe =
      /\b(?:int|char|short|long|float|double|void|bool|auto|size_t|ssize_t|uint\d+_t|int\d+_t|std::string|string|FILE|unsigned|signed|struct\s+\w+|class\s+\w+|std::vector<[^>]+>)\s*[*&\s]*([a-zA-Z_]\w*)/g;
    for (const m of line.matchAll(declRe)) {
      if (!keywords.has(m[1])) {
        scope.definedNames.add(m[1]);
        scope.assignedVars.push({ name: m[1], line: lineNum });
        if (C_TAINT_SOURCES.test(line)) {
          taintedVars.add(m[1]);
        }
      }
    }

    // Standalone function calls
    for (const m of line.matchAll(/(?<![.\w>:])([a-zA-Z_]\w*)\s*\(/g)) {
      const name = m[1];
      const idx = m.index ?? 0;
      if (keywords.has(name)) continue;
      // Skip function declarations/definitions
      if (fnMatch && fnMatch[1] === name) continue;
      scope.calledNames.push({ name, line: lineNum, col: idx + 1 });
    }
  }

  for (const call of scope.calledNames) {
    if (
      !scope.definedNames.has(call.name) &&
      !builtins.has(call.name) &&
      !keywords.has(call.name)
    ) {
      scope.undeclaredNames.push(call);
    }
  }

  const syntaxOk = syntaxIssues.length === 0;

  return {
    language,
    lines,
    maskedCode,
    maskedLines,
    noCommentCode,
    noCommentLines,
    syntaxOk,
    limitedAccuracy: !syntaxOk,
    syntaxIssues,
    scope,
    taintedVars,
    parserUsed:
      language === 'cpp'
        ? 'CODSEC C++ Structural Lexer & Parser'
        : 'CODSEC C Structural Lexer & Parser',
  };
}
