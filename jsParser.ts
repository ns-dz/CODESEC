import * as acorn from 'acorn';
import * as walk from 'acorn-walk';
import { JS_BUILTINS, JS_KEYWORDS } from '../builtins';
import type {
  ParsedFileInfo,
  ParsedScopeInfo,
  SyntaxIssue,
} from '../types';
import { maskCommentsAndStrings, normalizeLineEndings } from '../utils';

const JS_BUILTIN_SET = new Set(JS_BUILTINS);
const JS_KEYWORD_SET = new Set(JS_KEYWORDS);

const JS_TAINT_SOURCES =
  /\b(?:req\.(?:query|body|params|headers|cookies)|location\.(?:search|hash|href)|document\.(?:URL|cookie|referrer)|window\.name|process\.argv|prompt\s*\()/;

function checkFallbackBalance(
  lines: string[],
  maskedLines: string[],
  noCommentLines: string[]
): SyntaxIssue[] {
  const issues: SyntaxIssue[] = [];
  const stack: Array<{ ch: string; line: number; col: number }> = [];
  const pairs: Record<string, string> = { '(': ')', '[': ']', '{': '}' };
  const closeToOpen: Record<string, string> = { ')': '(', ']': '[', '}': '{' };

  // Quotes check (single/double only)
  for (let i = 0; i < noCommentLines.length; i++) {
    const line = noCommentLines[i];
    let j = 0;
    while (j < line.length) {
      const ch = line[j];
      if (ch === '"' || ch === "'") {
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
        if (!closed) {
          issues.push({
            line: i + 1,
            column: j + 1,
            subType: 'unclosed_quote',
            expectedChar: ch,
            message_ar: `علامة اقتباس (${ch}) غير مغلقة في السطر ${i + 1}.`,
            rawMessage: `Unterminated string literal (${ch})`,
            codeLine: lines[i],
            suggestedAfter: lines[i].trimEnd() + ch,
          });
        }
        continue;
      }
      j++;
    }
  }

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
          issues.push({
            line: i + 1,
            column: j + 1,
            subType:
              ch === ')'
                ? 'unclosed_paren'
                : ch === ']'
                ? 'unclosed_bracket'
                : 'unclosed_brace',
            message_ar: `قوس إغلاق غير مطابق '${ch}' في السطر ${i + 1}.`,
            rawMessage: `Unexpected token '${ch}'`,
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
    issues.push({
      line: unclosed.line,
      column: unclosed.col,
      subType,
      expectedChar: expected,
      message_ar: `${label} '${unclosed.ch}' مفتوح بدون إغلاق '${expected}'.`,
      rawMessage: `Missing closing '${expected}'`,
      codeLine: lineStr,
      suggestedAfter: lineStr.trimEnd() + expected,
    });
  }

  return issues;
}

export function parseJavaScript(rawContent: string): ParsedFileInfo {
  const code = normalizeLineEndings(rawContent);
  const lines = code.split('\n');
  const { maskedCode, noCommentCode } = maskCommentsAndStrings(code, 'javascript');
  const maskedLines = maskedCode.split('\n');
  const noCommentLines = noCommentCode.split('\n');

  const syntaxIssues: SyntaxIssue[] = [];
  let ast: acorn.Node | undefined;
  let syntaxOk = true;

  // Try parsing as ES module first, then script
  const parseAttempts: Array<'module' | 'script'> = ['module', 'script'];
  let parseErr: (Error & { loc?: { line: number; column: number } }) | null = null;

  for (const sourceType of parseAttempts) {
    try {
      ast = acorn.parse(code, {
        ecmaVersion: 'latest',
        sourceType,
        locations: true,
        allowReturnOutsideFunction: true,
        allowAwaitOutsideFunction: true,
        allowImportExportEverywhere: true,
        allowSuperOutsideMethod: true,
        allowHashBang: true,
      });
      parseErr = null;
      break;
    } catch (err) {
      parseErr = err as Error & { loc?: { line: number; column: number } };
    }
  }

  if (parseErr) {
    syntaxOk = false;
    const balanceIssues = checkFallbackBalance(lines, maskedLines, noCommentLines);
    if (balanceIssues.length > 0) {
      syntaxIssues.push(...balanceIssues);
    } else {
      const line = parseErr.loc?.line ?? 1;
      const col = (parseErr.loc?.column ?? 0) + 1;
      const lineStr = lines[line - 1] ?? '';
      const rawMsg = parseErr.message || 'SyntaxError';
      let message_ar = `خطأ في صياغة JavaScript: ${rawMsg}`;
      let subType: SyntaxIssue['subType'] = 'unexpected_token';
      let suggestedAfter: string | undefined;

      if (/unterminated string/i.test(rawMsg)) {
        subType = 'unclosed_quote';
        message_ar = 'سلسلة نصية غير مغلقة.';
        suggestedAfter = lineStr.trimEnd() + '"';
      } else if (/unexpected token/i.test(rawMsg)) {
        message_ar = `رمز غير متوقع عند السطر ${line}، العمود ${col}.`;
      } else if (/reserved word/i.test(rawMsg)) {
        subType = 'reserved_word';
        message_ar = 'استخدام خاطئ لكلمة محجوزة في JavaScript.';
      }

      syntaxIssues.push({
        line,
        column: col,
        subType,
        message_ar,
        rawMessage: rawMsg,
        codeLine: lineStr,
        suggestedAfter,
      });
    }
  }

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

  if (ast) {
    // Track lexical scopes for shadowing detection
    const declaredCounts = new Map<string, number[]>();

    try {
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      walk.simple(ast, {
        // eslint-disable-next-line @typescript-eslint/no-explicit-any
        ImportDeclaration(node: any) {
          const line = node.loc?.start.line ?? 1;
          for (const spec of node.specifiers ?? []) {
            if (spec.local?.name) {
              scope.definedNames.add(spec.local.name);
              scope.importedNames.push({
                name: spec.local.name,
                line,
                rawLine: lines[line - 1] ?? '',
              });
            }
          }
        },
        // eslint-disable-next-line @typescript-eslint/no-explicit-any
        FunctionDeclaration(node: any) {
          const line = node.loc?.start.line ?? 1;
          if (node.id?.name) {
            scope.definedNames.add(node.id.name);
          }
          for (const p of node.params ?? []) {
            if (p?.type === 'Identifier') scope.definedNames.add(p.name);
            if (p?.type === 'AssignmentPattern' && p.left?.type === 'Identifier') {
              scope.definedNames.add(p.left.name);
            }
            if (p?.type === 'RestElement' && p.argument?.type === 'Identifier') {
              scope.definedNames.add(p.argument.name);
            }
          }
          void line;
        },
        // eslint-disable-next-line @typescript-eslint/no-explicit-any
        FunctionExpression(node: any) {
          for (const p of node.params ?? []) {
            if (p?.type === 'Identifier') scope.definedNames.add(p.name);
            if (p?.type === 'AssignmentPattern' && p.left?.type === 'Identifier') {
              scope.definedNames.add(p.left.name);
            }
          }
        },
        // eslint-disable-next-line @typescript-eslint/no-explicit-any
        ArrowFunctionExpression(node: any) {
          for (const p of node.params ?? []) {
            if (p?.type === 'Identifier') scope.definedNames.add(p.name);
            if (p?.type === 'AssignmentPattern' && p.left?.type === 'Identifier') {
              scope.definedNames.add(p.left.name);
            }
          }
        },
        // eslint-disable-next-line @typescript-eslint/no-explicit-any
        ClassDeclaration(node: any) {
          if (node.id?.name) scope.definedNames.add(node.id.name);
        },
        // eslint-disable-next-line @typescript-eslint/no-explicit-any
        CatchClause(node: any) {
          if (node.param?.type === 'Identifier') {
            scope.definedNames.add(node.param.name);
          }
        },
        // eslint-disable-next-line @typescript-eslint/no-explicit-any
        VariableDeclaration(node: any) {
          const line = node.loc?.start.line ?? 1;
          const kind = node.kind as 'var' | 'let' | 'const';
          for (const decl of node.declarations ?? []) {
            if (decl?.id?.type === 'Identifier' && decl.id.name) {
              scope.definedNames.add(decl.id.name);
              scope.assignedVars.push({
                name: decl.id.name,
                line,
                isConst: kind === 'const',
                isLet: kind === 'let',
                isVar: kind === 'var',
              });
              const list = declaredCounts.get(decl.id.name) ?? [];
              list.push(line);
              declaredCounts.set(decl.id.name, list);
              if (list.length > 1) {
                scope.shadowedNames.push({ name: decl.id.name, line });
              }
              const orig = lines[line - 1] ?? '';
              if (JS_TAINT_SOURCES.test(orig)) {
                taintedVars.add(decl.id.name);
              }
            }
          }
        },
        // eslint-disable-next-line @typescript-eslint/no-explicit-any
        CallExpression(node: any) {
          if (node.callee?.type === 'Identifier') {
            scope.calledNames.push({
              name: node.callee.name,
              line: node.callee.loc?.start.line ?? 1,
              col: (node.callee.loc?.start.column ?? 0) + 1,
            });
          }
        },
        // eslint-disable-next-line @typescript-eslint/no-explicit-any
        Identifier(node: any) {
          recordUse(node.name, node.loc?.start.line ?? 1);
        },
      });
    } catch {
      // Fall back silently to line token scanning if AST walk hits an unexpected node
      for (let i = 0; i < maskedLines.length; i++) {
        const line = maskedLines[i];
        const lineNum = i + 1;
        for (const m of line.matchAll(/\b(?:const|let|var|function|class)\s+([a-zA-Z_$][\w$]*)/g)) {
          scope.definedNames.add(m[1]);
        }
        for (const m of line.matchAll(/(?<![.\w])([a-zA-Z_$][\w$]*)\s*\(/g)) {
          if (!JS_KEYWORD_SET.has(m[1])) {
            scope.calledNames.push({ name: m[1], line: lineNum, col: (m.index ?? 0) + 1 });
          }
        }
      }
    }
  } else {
    // Fallback token scan when syntax fails so typo detection still runs
    for (let i = 0; i < maskedLines.length; i++) {
      const line = maskedLines[i];
      const lineNum = i + 1;
      for (const m of line.matchAll(/\b(?:const|let|var|function|class)\s+([a-zA-Z_$][\w$]*)/g)) {
        scope.definedNames.add(m[1]);
      }
      for (const m of line.matchAll(/(?<![.\w])([a-zA-Z_$][\w$]*)\s*\(/g)) {
        if (!JS_KEYWORD_SET.has(m[1])) {
          scope.calledNames.push({ name: m[1], line: lineNum, col: (m.index ?? 0) + 1 });
        }
      }
    }
  }

  for (const call of scope.calledNames) {
    if (
      !scope.definedNames.has(call.name) &&
      !JS_BUILTIN_SET.has(call.name) &&
      !JS_KEYWORD_SET.has(call.name)
    ) {
      scope.undeclaredNames.push(call);
    }
  }

  return {
    language: 'javascript',
    lines,
    maskedCode,
    maskedLines,
    noCommentCode,
    noCommentLines,
    syntaxOk,
    limitedAccuracy: !syntaxOk,
    syntaxIssues,
    ast,
    scope,
    taintedVars,
    parserUsed: syntaxOk
      ? 'Acorn AST + Scope Analyzer'
      : 'Acorn (استكمال نصي بدقة محدودة بعد خطأ صياغة)',
  };
}
