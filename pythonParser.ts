import { PYTHON_BUILTINS, PYTHON_KEYWORDS } from '../builtins';
import type {
  ParsedFileInfo,
  ParsedScopeInfo,
  SyntaxIssue,
} from '../types';
import { maskCommentsAndStrings, normalizeLineEndings } from '../utils';

const PY_BUILTIN_SET = new Set(PYTHON_BUILTINS);
const PY_KEYWORD_SET = new Set(PYTHON_KEYWORDS);

const PY_TAINT_SOURCES =
  /\b(?:input\s*\(|request\.(?:args|form|json|values|data|headers|cookies|GET|POST|query_params)|sys\.argv|os\.environ|os\.getenv)/;

function suggestCloseChar(line: string, expected: string): string {
  return line.replace(/\s+$/, '') + expected;
}

export function parsePython(rawContent: string): ParsedFileInfo {
  const code = normalizeLineEndings(rawContent);
  const lines = code.split('\n');
  const { maskedCode, noCommentCode } = maskCommentsAndStrings(code, 'python');
  const maskedLines = maskedCode.split('\n');
  const noCommentLines = noCommentCode.split('\n');

  const syntaxIssues: SyntaxIssue[] = [];

  // 1. Check unclosed string quotes line-by-line (skipping triple-quoted strings)
  let inTriple: string | null = null;
  let tripleStartLine = 0;
  for (let i = 0; i < noCommentLines.length; i++) {
    const line = noCommentLines[i];
    const lineNum = i + 1;
    let j = 0;
    while (j < line.length) {
      const ch = line[j];
      if (inTriple) {
        if (ch === '\\') {
          j += 2;
          continue;
        }
        if (line.slice(j, j + 3) === inTriple) {
          inTriple = null;
          j += 3;
          continue;
        }
        j++;
        continue;
      }
      if (line.slice(j, j + 3) === '"""' || line.slice(j, j + 3) === "'''") {
        inTriple = line.slice(j, j + 3);
        tripleStartLine = lineNum;
        j += 3;
        continue;
      }
      if (ch === '"' || ch === "'") {
        const quote = ch;
        let closed = false;
        j++;
        while (j < line.length) {
          if (line[j] === '\\') {
            j += 2;
            continue;
          }
          if (line[j] === quote) {
            closed = true;
            j++;
            break;
          }
          j++;
        }
        if (!closed) {
          syntaxIssues.push({
            line: lineNum,
            column: j + 1,
            subType: 'unclosed_quote',
            expectedChar: quote,
            message_ar: `علامة اقتباس (${quote}) غير مغلقة في السطر ${lineNum}.`,
            rawMessage: `unterminated string literal (${quote})`,
            codeLine: lines[i],
            suggestedAfter: suggestCloseChar(lines[i], quote),
          });
        }
        continue;
      }
      j++;
    }
  }
  if (inTriple) {
    syntaxIssues.push({
      line: tripleStartLine,
      column: 1,
      subType: 'unclosed_quote',
      expectedChar: inTriple,
      message_ar: `سلسلة نصية متعددة الأسطر (${inTriple}) غير مغلقة.`,
      rawMessage: 'unterminated triple-quoted string literal',
      codeLine: lines[tripleStartLine - 1] ?? '',
      suggestedAfter: (lines[tripleStartLine - 1] ?? '') + inTriple,
    });
  }

  // 2. Bracket/Paren/Brace balance using masked code (comments & string interiors removed)
  const stack: Array<{ ch: string; line: number; col: number }> = [];
  const pairs: Record<string, string> = { '(': ')', '[': ']', '{': '}' };
  const closeToOpen: Record<string, string> = { ')': '(', ']': '[', '}': '{' };

  for (let i = 0; i < maskedLines.length; i++) {
    const line = maskedLines[i];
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
            rawMessage: `unmatched '${ch}'`,
            codeLine: lines[i],
            suggestedAfter: lines[i].slice(0, j) + lines[i].slice(j + 1),
          });
        }
      }
    }
  }
  // Report remaining unclosed openers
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
      unclosed.ch === '(' ? 'قوس دائري' : unclosed.ch === '[' ? 'قوس مربع' : 'قوس معقوف';
    syntaxIssues.push({
      line: unclosed.line,
      column: unclosed.col,
      subType,
      expectedChar: expected,
      message_ar: `${label} '${unclosed.ch}' مفتوح بدون إغلاق '${expected}'.`,
      rawMessage: `'${unclosed.ch}' was never closed`,
      codeLine: lineStr,
      suggestedAfter: suggestCloseChar(lineStr, expected),
    });
  }

  // 3. Check TabError / mixed indentation & missing colons on compound headers
  let hasTabs = false;
  let hasSpaces = false;
  const headerRe =
    /^\s*(def|class|if|elif|else|for|while|try|except|finally|with|async\s+def|async\s+for|async\s+with)\b/;
  let parenDepth = 0;

  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i];
    const masked = maskedLines[i];
    if (!masked.trim()) continue;

    // TabError / Indentation check
    const indentMatch = raw.match(/^([ \t]+)/);
    if (indentMatch && parenDepth === 0) {
      const indent = indentMatch[1];
      if (indent.includes('\t') && indent.includes(' ')) {
        syntaxIssues.push({
          line: i + 1,
          column: 1,
          subType: 'tab_error',
          message_ar: 'خلط بين المسافات (spaces) وعلامات الجدولة (tabs) في نفس السطر.',
          rawMessage: 'TabError: inconsistent use of tabs and spaces in indentation',
          codeLine: raw,
          suggestedAfter: raw.replace(/\t/g, '    '),
        });
      } else if (indent.includes('\t')) {
        hasTabs = true;
      } else {
        hasSpaces = true;
        // Odd indentation check (not multiple of 2 or 4 when previous line expects indent)
        if (i > 0) {
          const prevMasked = maskedLines[i - 1]?.trim() ?? '';
          if (
            prevMasked.endsWith(':') &&
            indent.length % 2 !== 0 &&
            indent.length < 8
          ) {
            syntaxIssues.push({
              line: i + 1,
              column: indent.length + 1,
              subType: 'indentation',
              message_ar: `مسافة بادئة غير منتظمة (${indent.length} مسافات). يُنصح باستخدام 4 مسافات.`,
              rawMessage: 'IndentationError: unexpected indent',
              codeLine: raw,
              suggestedAfter: '    ' + raw.trimStart(),
            });
          }
        }
      }
    }

    // Missing colon on single-line compound statement header
    const trimmedMasked = masked.trim();
    if (parenDepth === 0 && headerRe.test(masked)) {
      // Make sure parens are balanced on this line before requiring colon
      const opens = (masked.match(/\(/g) ?? []).length;
      const closes = (masked.match(/\)/g) ?? []).length;
      const kw = trimmedMasked.split(/\s|\(/)[0];
      const isSimpleHeader =
        opens === closes &&
        !trimmedMasked.includes(':') &&
        !trimmedMasked.endsWith('\\') &&
        !(kw === 'if' && /\belse\b/.test(trimmedMasked));
      // Avoid flagging `from x import y` or `for x in y` inside comprehension
      const looksLikeComp =
        (kw === 'for' || kw === 'if') && /[\[\]{}()]/.test(trimmedMasked);
      if (isSimpleHeader && !looksLikeComp) {
        // Ensure it looks like a real statement header (e.g. `def foo():` or `if x == 1` or `else`)
        const validHeader =
          /^(?:def|async\s+def)\s+\w+\s*\([^)]*\)\s*(?:->\s*[^:]+)?$/.test(trimmedMasked) ||
          /^class\s+\w+(?:\([^)]*\))?$/.test(trimmedMasked) ||
          /^(?:if|elif|while|for|async\s+for|with|async\s+with)\s+.+$/.test(trimmedMasked) ||
          /^(?:else|try|finally|except(?:\s+.+)?)$/.test(trimmedMasked);
        if (validHeader) {
          syntaxIssues.push({
            line: i + 1,
            column: raw.trimEnd().length + 1,
            subType: 'missing_colon',
            expectedChar: ':',
            message_ar: `نقطتان ':' ناقصتان في نهاية جملة '${kw}'.`,
            rawMessage: "SyntaxError: expected ':'",
            codeLine: raw,
            suggestedAfter: raw.trimEnd() + ':',
          });
        }
      }
    }

    // Expected indented block check after `:` header with no following indented statement
    if (
      parenDepth === 0 &&
      headerRe.test(masked) &&
      trimmedMasked.endsWith(':')
    ) {
      const curIndent = (raw.match(/^[ \t]*/) ?? [''])[0].length;
      let nextIdx = i + 1;
      while (nextIdx < maskedLines.length && !maskedLines[nextIdx].trim()) {
        nextIdx++;
      }
      if (nextIdx >= maskedLines.length) {
        // Allow trailing `pass` omission check only if single-line snippet? Flag IndentationError.
        syntaxIssues.push({
          line: i + 1,
          column: raw.trimEnd().length + 1,
          subType: 'indentation',
          message_ar: 'كتلة برمجية مفقودة بعد النقطتين ":" (يجب إضافة كود مُزاح أو pass).',
          rawMessage: 'IndentationError: expected an indented block',
          codeLine: raw,
          suggestedAfter: `${raw}\n${' '.repeat(curIndent + 4)}pass`,
        });
      } else {
        const nextIndent = (lines[nextIdx].match(/^[ \t]*/) ?? [''])[0].length;
        if (nextIndent <= curIndent) {
          syntaxIssues.push({
            line: nextIdx + 1,
            column: 1,
            subType: 'indentation',
            message_ar: `يُتوقع إزاحة السطر ${nextIdx + 1} داخل الكتلة التي تبدأ بالسطر ${i + 1}.`,
            rawMessage: 'IndentationError: expected an indented block',
            codeLine: lines[nextIdx],
            suggestedAfter: ' '.repeat(curIndent + 4) + lines[nextIdx].trimStart(),
          });
        }
      }
    }

    for (const ch of masked) {
      if (ch === '(' || ch === '[' || ch === '{') parenDepth++;
      else if (ch === ')' || ch === ']' || ch === '}') parenDepth = Math.max(0, parenDepth - 1);
    }
  }

  if (hasTabs && hasSpaces) {
    const firstTabLine = lines.findIndex((l) => /^\t/.test(l)) + 1;
    if (firstTabLine > 0) {
      syntaxIssues.push({
        line: firstTabLine,
        column: 1,
        subType: 'tab_error',
        message_ar: 'الملف يخلط بين علامات الجدولة (tabs) والمسافات (spaces) للإزاحة.',
        rawMessage: 'TabError: inconsistent use of tabs and spaces in indentation',
        codeLine: lines[firstTabLine - 1],
        suggestedAfter: lines[firstTabLine - 1].replace(/^\t+/, (m) => '    '.repeat(m.length)),
      });
    }
  }

  // 4. Scope analysis (imports, definitions, parameters, calls, used names, taint)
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

  const recordUse = (name: string, line: number) => {
    const arr = scope.usedNames.get(name) ?? [];
    arr.push(line);
    scope.usedNames.set(name, arr);
  };

  for (let i = 0; i < maskedLines.length; i++) {
    const line = maskedLines[i];
    const orig = lines[i];
    const lineNum = i + 1;
    if (!line.trim()) continue;

    // Imports: `import os`, `import numpy as np`
    const importMatch = line.match(/^\s*import\s+(.+)$/);
    if (importMatch) {
      const parts = importMatch[1].split(',');
      for (const p of parts) {
        const asMatch = p.trim().match(/^([\w.]+)(?:\s+as\s+(\w+))?$/);
        if (asMatch) {
          const localName = asMatch[2] || asMatch[1].split('.')[0];
          scope.definedNames.add(localName);
          scope.importedNames.push({ name: localName, line: lineNum, rawLine: orig });
        }
      }
      continue;
    }

    // From imports: `from os import path, getcwd as gc`
    const fromMatch = line.match(/^\s*from\s+[\w.]+\s+import\s+(.+)$/);
    if (fromMatch) {
      const body = fromMatch[1].replace(/[()]/g, '');
      const parts = body.split(',');
      for (const p of parts) {
        const trimmed = p.trim();
        if (!trimmed || trimmed === '*') continue;
        const asMatch = trimmed.match(/^(\w+)(?:\s+as\s+(\w+))?$/);
        if (asMatch) {
          const localName = asMatch[2] || asMatch[1];
          scope.definedNames.add(localName);
          scope.importedNames.push({ name: localName, line: lineNum, rawLine: orig });
        }
      }
      continue;
    }

    // Function definitions & parameters
    const defMatch = line.match(/^\s*(?:async\s+)?def\s+(\w+)\s*\(([^)]*)\)?/);
    if (defMatch) {
      const fnName = defMatch[1];
      scope.definedNames.add(fnName);
      if (PY_BUILTIN_SET.has(fnName) && !fnName.startsWith('__')) {
        scope.shadowedNames.push({ name: fnName, line: lineNum, builtin: true });
      }
      const paramsStr = defMatch[2] || '';
      for (const rawParam of paramsStr.split(',')) {
        const p = rawParam
          .trim()
          .replace(/^\*+/, '')
          .split('=')[0]
          .split(':')[0]
          .trim();
        if (p && /^\w+$/.test(p)) {
          scope.definedNames.add(p);
        }
      }
    }

    // Class definitions
    const classMatch = line.match(/^\s*class\s+(\w+)\b/);
    if (classMatch) {
      scope.definedNames.add(classMatch[1]);
    }

    // For loop variables
    const forMatch = line.match(/^\s*(?:async\s+)?for\s+([^:]+?)\s+in\s+/);
    if (forMatch) {
      for (const id of forMatch[1].matchAll(/\b([a-zA-Z_]\w*)\b/g)) {
        if (!PY_KEYWORD_SET.has(id[1])) {
          scope.definedNames.add(id[1]);
        }
      }
    }

    // with ... as var:
    const withAsMatches = line.matchAll(/\bas\s+([a-zA-Z_]\w*)\b/g);
    for (const m of withAsMatches) {
      scope.definedNames.add(m[1]);
    }

    // except Ex as e:
    const exceptAs = line.match(/^\s*except\b[^:]*\bas\s+([a-zA-Z_]\w*)/);
    if (exceptAs) {
      scope.definedNames.add(exceptAs[1]);
    }

    // Simple assignment: `x = ...` (ignore `==`, `!=`, `<=`, `>=`, keyword args inside calls if preceded by `(` or `,`)
    const assignMatch = line.match(/^\s*([a-zA-Z_]\w*)(?:\s*:\s*[^=]+)?\s*=(?!=)\s*(.*)$/);
    if (assignMatch && !PY_KEYWORD_SET.has(assignMatch[1])) {
      const varName = assignMatch[1];
      const rhs = assignMatch[2];
      scope.definedNames.add(varName);
      scope.assignedVars.push({ name: varName, line: lineNum });
      if (PY_BUILTIN_SET.has(varName) && !['True', 'False', 'None'].includes(varName)) {
        scope.shadowedNames.push({ name: varName, line: lineNum, builtin: true });
      }
      if (PY_TAINT_SOURCES.test(rhs)) {
        taintedVars.add(varName);
      } else {
        for (const t of taintedVars) {
          if (new RegExp(`\\b${t}\\b`).test(rhs)) {
            taintedVars.add(varName);
            break;
          }
        }
      }
      // Track identifiers used on RHS
      for (const m of rhs.matchAll(/(?<![.\w])([a-zA-Z_]\w*)\b/g)) {
        if (!PY_KEYWORD_SET.has(m[1])) {
          recordUse(m[1], lineNum);
        }
      }
    } else {
      // Track non-assignment identifier uses (avoid matching `def foo` / `class foo`)
      const skipDefPrefix = /^\s*(?:async\s+)?(?:def|class)\s+(\w+)/.exec(line);
      for (const m of line.matchAll(/(?<![.\w])([a-zA-Z_]\w*)\b/g)) {
        const name = m[1];
        if (PY_KEYWORD_SET.has(name)) continue;
        if (skipDefPrefix && m.index !== undefined && line.slice(0, m.index).trim() === skipDefPrefix[0].trim().replace(/\s+\w+$/, '')) {
          continue;
        }
        // Ignore keyword arguments inside calls like `foo(shell=True)`
        const after = line.slice((m.index ?? 0) + name.length);
        if (/^\s*=(?!=)/.test(after)) continue;
        recordUse(name, lineNum);
      }
    }

    // Track standalone function calls `foo(` (not methods `obj.foo(` and not `def foo(`)
    for (const m of line.matchAll(/(?<![.\w])([a-zA-Z_]\w*)\s*\(/g)) {
      const name = m[1];
      const idx = m.index ?? 0;
      if (PY_KEYWORD_SET.has(name)) continue;
      const before = line.slice(0, idx);
      if (/\b(?:def|class)\s+$/.test(before)) continue;
      // Ignore `lambda` or decorator edge cases
      scope.calledNames.push({ name, line: lineNum, col: idx + 1 });
    }
  }

  // Second pass: collect undeclared called names
  for (const call of scope.calledNames) {
    if (
      !scope.definedNames.has(call.name) &&
      !PY_BUILTIN_SET.has(call.name) &&
      !PY_KEYWORD_SET.has(call.name)
    ) {
      scope.undeclaredNames.push(call);
    }
  }

  const syntaxOk = syntaxIssues.length === 0;

  return {
    language: 'python',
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
    parserUsed: 'CODSEC Python Tokenizer & Block Parser',
  };
}
