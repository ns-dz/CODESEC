import type { RuleDefinition } from '../types';
import { makeRegexMatches } from './helpers';

export const jsRules: RuleDefinition[] = [
  // ---------- Security ----------
  {
    id: 'js/eval-exec',
    title_ar: 'تنفيذ شيفرة ديناميكية غير آمنة (eval / new Function)',
    category: 'security',
    kind: 'vulnerability',
    languages: ['javascript'],
    defaultSeverity: 'critical',
    defaultScore: 90,
    cwe: 'CWE-95',
    owasp: 'A03:2021 Injection',
    references: ['https://cwe.mitre.org/data/definitions/95.html'],
    detect: (ctx) => {
      const m1 = makeRegexMatches(ctx, /\b(eval|new\s+Function)\s*\(/, {
        score: 90,
        severity: 'critical',
        symbolFrom: (m) => m[1].trim(),
        impact_ar: 'تنفيذ كود JavaScript عشوائي داخل المتصفح أو الخادم',
        exploitability: 'high',
        exposure: 'direct',
        exploitScenario: (_l, m) =>
          `تمرير مدخل غير موثوق إلى ${m[1].trim()} يتيح تنفيذ شيفرة ضارة بصلاحيات التطبيق.`,
        transformAfter: (orig) =>
          orig.includes('eval(')
            ? orig.replace(/\beval\s*\(([^)]+)\)/, 'JSON.parse($1)')
            : orig.replace(/\bnew\s+Function\s*\([^)]*\)/, '(() => { /* استبدل النص بدالة صريحة */ })'),
      });
      const m2 = makeRegexMatches(ctx, /\bsetTimeout\s*\(\s*["'`]/, {
        useNoCommentLines: true,
        score: 82,
        severity: 'high',
        symbolFrom: () => 'setTimeout',
        impact_ar: 'تنفيذ كود JavaScript من نص داخل setTimeout',
        exploitability: 'high',
        exposure: 'direct',
        exploitScenario: () => 'تمرير نص غير موثوق إلى setTimeout() ينفّذه مثل eval().',
        transformAfter: (orig) =>
          orig.replace(
            /setTimeout\s*\(\s*(["'`][^"'`]+["'`])/,
            'setTimeout(() => { /* استبدل النص بدالة */ }'
          ),
      });
      return [...m1, ...m2];
    },
    explain: (m) =>
      `يستخدم السطر ${m.line} آلية تنفيذ ديناميكي (${m.symbol}) تُعد من أخطر مصادر حقن الشيفرة في JavaScript.`,
    fix: () =>
      'استبدل eval/new Function بـ JSON.parse للبيانات، أو بدوال صريحة/خريطة دوال (allowlist)، ومرّر دالة لـ setTimeout.',
  },
  {
    id: 'js/dom-xss',
    title_ar: 'احتمال ثغرة XSS عبر innerHTML أو document.write',
    category: 'security',
    kind: 'vulnerability',
    languages: ['javascript'],
    defaultSeverity: 'high',
    defaultScore: 82,
    cwe: 'CWE-79',
    owasp: 'A03:2021 Injection',
    references: ['https://cwe.mitre.org/data/definitions/79.html'],
    detect: (ctx) =>
      makeRegexMatches(ctx, /\.(innerHTML|outerHTML)\s*=|document\.write\s*\(/, {
        score: 82,
        severity: 'high',
        symbolFrom: (m) => m[1] ?? 'document.write',
        impact_ar: 'تنفيذ سكريبتات ضارة في متصفح الضحية وسرقة الجلسات',
        exploitability: 'high',
        exposure: 'direct',
        exploitScenario: (_l, m) =>
          `إدراج بيانات خارجية غير منقاة عبر ${m[1] ?? 'document.write'} يسمح بحقن وسوم HTML وسكريبتات.`,
        transformAfter: (orig) =>
          orig
            .replace(/\.innerHTML\s*=/, '.textContent =')
            .replace(/\.outerHTML\s*=/, '.textContent =')
            .replace(/document\.write\s*\(/, 'document.body.append(document.createTextNode('),
      }),
    explain: (m) =>
      `السطر ${m.line} يحقن محتوى HTML مباشرة باستخدام ${m.symbol} دون تنقية ظاهرة.`,
    fix: () => 'استخدم textContent للنصوص، أو نقِّ المحتوى بمكتبة موثوقة مثل DOMPurify إذا لزم إدراج HTML.',
  },
  {
    id: 'js/react-dangerous-html',
    title_ar: 'استخدام dangerouslySetInnerHTML في React',
    category: 'security',
    kind: 'vulnerability',
    languages: ['javascript'],
    defaultSeverity: 'high',
    defaultScore: 78,
    cwe: 'CWE-79',
    owasp: 'A03:2021 Injection',
    detect: (ctx) =>
      makeRegexMatches(ctx, /\bdangerouslySetInnerHTML\b/, {
        score: 78,
        severity: 'high',
        impact_ar: 'ثغرة XSS عند عرض HTML غير منقى',
        exploitability: 'high',
        exposure: 'direct',
        exploitScenario: () =>
          'تمرير نص غير موثوق إلى dangerouslySetInnerHTML ينفّذ أي سكريبت مُضمَّن في متصفح المستخدم.',
        transformAfter: (orig) =>
          orig.replace(/__html\s*:\s*([^}\s]+)/, '__html: DOMPurify.sanitize($1)'),
      }),
    explain: (m) => `السطر ${m.line} يستخدم dangerouslySetInnerHTML لعرض HTML خام.`,
    fix: () => 'اعرض النص عبر JSX العادي، أو نقّهِ أولًا باستخدام DOMPurify.sanitize().',
  },
  {
    id: 'js/command-injection',
    title_ar: 'حقن أوامر النظام عبر child_process.exec',
    category: 'security',
    kind: 'vulnerability',
    languages: ['javascript'],
    defaultSeverity: 'critical',
    defaultScore: 86,
    cwe: 'CWE-78',
    owasp: 'A03:2021 Injection',
    detect: (ctx) =>
      makeRegexMatches(ctx, /\b(?:child_process\.)?(exec|execSync)\s*\(/, {
        score: 86,
        severity: 'critical',
        symbolFrom: (m) => m[1],
        impact_ar: 'تنفيذ أوامر عشوائية على نظام تشغيل الخادم',
        exploitability: 'high',
        exposure: 'direct',
        exploitScenario: (_l, m) =>
          `تمرير مدخل غير موثوق إلى ${m[1]}() يشغّله عبر shell ما يتيح ربط أوامر إضافية.`,
        transformAfter: (orig, m) =>
          orig.replace(
            new RegExp(`\\b${m[1]}\\s*\\(`),
            m[1] === 'execSync' ? 'execFileSync("cmd", [' : 'execFile("cmd", ['
          ),
      }),
    explain: (m) => `السطر ${m.line} يستدعي ${m.symbol}() التي تُنفّذ الأوامر عبر غلاف النظام.`,
    fix: () => 'استخدم execFile() أو spawn() بتمرير المعاملات كمصفوفة مع shell: false.',
  },
  {
    id: 'js/sql-nosql-injection',
    title_ar: 'حقن SQL أو NoSQL محتمل',
    category: 'security',
    kind: 'vulnerability',
    languages: ['javascript'],
    defaultSeverity: 'critical',
    defaultScore: 86,
    cwe: 'CWE-89',
    owasp: 'A03:2021 Injection',
    references: ['https://cwe.mitre.org/data/definitions/89.html'],
    detect(ctx) {
      // 1. Direct inline query building or MongoDB $where (exclude matches inside string literals)
      const direct = makeRegexMatches(
        ctx,
        /\.(?:query|execute|run|all|raw)\s*\(\s*(?:`[^`]*\$\{|["'][^"']*["']\s*\+)|\$where\s*:/,
        {
          useNoCommentLines: true,
          score: 86,
          severity: 'critical',
          impact_ar: 'تجاوز المصادقة أو تسريب وتعديل بيانات القاعدة',
          exploitability: 'high',
          exposure: 'direct',
          exploitScenario: () =>
            'دمج مدخلات المستخدم داخل نص الاستعلام أو استخدام $where يسمح بتغيير منطق الاستعلام.',
          transformAfter: (orig) =>
            orig.includes('$where')
              ? orig.replace(/\$where\s*:.*$/, '/* استبدل $where باستعلام JSON مهيكل */')
              : orig.replace(
                  /\.(?:query|execute|run|all|raw)\s*\([^)]*\)/,
                  '.query("SELECT * FROM users WHERE id = ?", [userId])'
                ),
        }
      ).filter((m) => {
        const masked = ctx.parsed.maskedLines[m.line - 1] ?? '';
        const slice = masked.slice(Math.max(0, (m.column ?? 1) - 1));
        return /^(?:\.(?:query|execute|run|all|raw)\s*\(|\$where\s*:)/.test(slice);
      });

      // 2. AST intra-scope taint tracking for intermediate SQL variables
      const SQL_KW = /\b(?:SELECT|INSERT|UPDATE|DELETE)\b/i;
      const SQL_SINKS = new Set(['query', 'execute', 'run', 'all', 'raw']);
      const reportedLines = new Set(direct.map((m) => m.line));
      const taintedMatches: ReturnType<typeof makeRegexMatches> = [];

      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      const getLiteralText = (node: any): string => {
        if (!node) return '';
        if (node.type === 'Literal' && typeof node.value === 'string') return node.value;
        if (node.type === 'TemplateLiteral') {
          return (node.quasis ?? []).map((q: { value?: { raw?: string } }) => q.value?.raw ?? '').join('');
        }
        if (node.type === 'BinaryExpression' && node.operator === '+') {
          return getLiteralText(node.left) + ' ' + getLiteralText(node.right);
        }
        return '';
      };

      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      const isEscapeCall = (node: any): boolean => {
        if (!node || node.type !== 'CallExpression') return false;
        const callee = node.callee;
        if (callee?.type === 'MemberExpression' && callee.property?.type === 'Identifier') {
          return /^(?:escape|escapeLiteral|escapeId|escapeIdentifier|quote|sanitizeSql)$/i.test(
            callee.property.name
          );
        }
        if (callee?.type === 'Identifier') {
          return /^(?:escape|escapeLiteral|escapeId|escapeIdentifier|sanitizeSql)$/i.test(
            callee.name
          );
        }
        return false;
      };

      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      const isDynamicSqlExpr = (node: any): boolean => {
        if (!node) return false;
        if (node.type === 'TemplateLiteral') {
          const text = getLiteralText(node);
          if (!SQL_KW.test(text) || (node.expressions?.length ?? 0) === 0) return false;
          // If every interpolated expression is explicitly escaped via a known sanitizer, skip
          const hasUnsafeExpr = (node.expressions ?? []).some(
            (expr: unknown) => !isEscapeCall(expr)
          );
          return hasUnsafeExpr;
        }
        if (node.type === 'BinaryExpression' && node.operator === '+') {
          const text = getLiteralText(node);
          if (!SQL_KW.test(text)) return false;
          // At least one side must be a non-literal, non-escaped expression
          const hasUnsafeOperand = (
            // eslint-disable-next-line @typescript-eslint/no-explicit-any
            n: any
          ): boolean => {
            if (!n) return false;
            if (n.type === 'Literal') return false;
            if (isEscapeCall(n)) return false;
            if (n.type === 'BinaryExpression' && n.operator === '+') {
              return hasUnsafeOperand(n.left) || hasUnsafeOperand(n.right);
            }
            return true;
          };
          return hasUnsafeOperand(node);
        }
        return false;
      };

      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      const isParameterizedCall = (callNode: any): boolean => {
        const args = callNode.arguments ?? [];
        if (args.length >= 2 && args[1]?.type === 'ArrayExpression') {
          return true;
        }
        return false;
      };

      // Track functions that forward a parameter directly into a SQL sink
      const sqlSinkFns = new Map<string, { paramIndex: number; sink: string }>();

      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      const collectSqlSinkFunctions = (programAst: any) => {
        if (!programAst || !Array.isArray(programAst.body)) return;
        // eslint-disable-next-line @typescript-eslint/no-explicit-any
        const checkFn = (name: string, fnNode: any) => {
          const params = (fnNode?.params ?? [])
            // eslint-disable-next-line @typescript-eslint/no-explicit-any
            .map((p: any) => (p?.type === 'Identifier' ? p.name : null));
          if (params.length === 0) return;
          // eslint-disable-next-line @typescript-eslint/no-explicit-any
          const scan = (n: any) => {
            if (!n || typeof n !== 'object') return;
            if (
              n.type === 'CallExpression' &&
              n.callee?.type === 'MemberExpression' &&
              n.callee.property?.type === 'Identifier' &&
              SQL_SINKS.has(n.callee.property.name) &&
              !isParameterizedCall(n) &&
              n.arguments?.[0]?.type === 'Identifier'
            ) {
              const idx = params.indexOf(n.arguments[0].name);
              if (idx >= 0) {
                sqlSinkFns.set(name, { paramIndex: idx, sink: n.callee.property.name });
                return;
              }
            }
            for (const key of Object.keys(n)) {
              if (key === 'loc' || key === 'start' || key === 'end' || key === 'type') continue;
              const val = n[key];
              if (Array.isArray(val)) {
                for (const item of val) {
                  if (item && typeof item.type === 'string') scan(item);
                }
              } else if (val && typeof val.type === 'string') {
                scan(val);
              }
            }
          };
          scan(fnNode.body);
        };

        for (const stmt of programAst.body) {
          if (stmt.type === 'FunctionDeclaration' && stmt.id?.name) {
            checkFn(stmt.id.name, stmt);
          } else if (stmt.type === 'VariableDeclaration') {
            for (const decl of stmt.declarations ?? []) {
              if (
                decl.id?.type === 'Identifier' &&
                (decl.init?.type === 'ArrowFunctionExpression' ||
                  decl.init?.type === 'FunctionExpression')
              ) {
                checkFn(decl.id.name, decl.init);
              }
            }
          }
        }
      };

      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      const lookupTaint = (scopes: Array<Map<string, number>>, name: string): number | null => {
        for (let i = scopes.length - 1; i >= 0; i--) {
          if (scopes[i].has(name)) return scopes[i].get(name) ?? null;
        }
        return null;
      };

      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      const walkScope = (node: any, scopes: Array<Map<string, number>>) => {
        if (!node || typeof node !== 'object') return;

        const isNewScope =
          node.type === 'FunctionDeclaration' ||
          node.type === 'FunctionExpression' ||
          node.type === 'ArrowFunctionExpression' ||
          node.type === 'BlockStatement' ||
          node.type === 'Program';

        const activeScopes = isNewScope
          ? [...scopes, new Map<string, number>()]
          : scopes;
        const currentScope = activeScopes[activeScopes.length - 1];

        if (node.type === 'VariableDeclaration') {
          for (const decl of node.declarations ?? []) {
            if (decl.id?.type === 'Identifier' && decl.init) {
              const name = decl.id.name;
              if (isDynamicSqlExpr(decl.init)) {
                currentScope.set(name, decl.loc?.start.line ?? 1);
              } else {
                // Re-declaration in same scope clears prior taint
                currentScope.delete(name);
              }
            }
          }
        } else if (
          node.type === 'AssignmentExpression' &&
          node.left?.type === 'Identifier'
        ) {
          const name = node.left.name;
          if (isDynamicSqlExpr(node.right)) {
            currentScope.set(name, node.loc?.start.line ?? 1);
          } else {
            currentScope.delete(name);
          }
        } else if (
          node.type === 'CallExpression' &&
          node.callee?.type === 'MemberExpression' &&
          node.callee.property?.type === 'Identifier' &&
          SQL_SINKS.has(node.callee.property.name)
        ) {
          const firstArg = node.arguments?.[0];
          const line = node.loc?.start.line ?? 1;
          if (
            firstArg?.type === 'Identifier' &&
            !isParameterizedCall(node) &&
            !reportedLines.has(line)
          ) {
            const taintedLine = lookupTaint(activeScopes, firstArg.name);
            if (taintedLine !== null) {
              const origLine = ctx.parsed.lines[line - 1] ?? '';
              const sink = node.callee.property.name;
              reportedLines.add(line);
              taintedMatches.push({
                line,
                column: (node.loc?.start.column ?? 0) + 1,
                codeLine: origLine,
                symbol: firstArg.name,
                detail: `المتغير "${firstArg.name}" بُني بدمج نصي في السطر ${taintedLine} ثم مُرّر إلى .${sink}()`,
                beforeCode: origLine,
                afterCode: origLine.replace(
                  new RegExp(`\\.${sink}\\s*\\(\\s*${firstArg.name}\\s*\\)`),
                  `.${sink}("SELECT * FROM users WHERE id = ?", [param])`
                ),
                severityScore: 84,
                severity: 'high',
                confidence: 'medium',
                impact_ar: 'تجاوز المصادقة أو تسريب وتعديل بيانات قاعدة البيانات',
                exploitability: 'high',
                exposure: 'direct',
                exploitScenario_ar: `المتغير "${firstArg.name}" يحتوي على استعلام SQL مبني بدمج نصوص غير معاملة، مما يتيح تغيير بنية الاستعلام.`,
              });
            }
          }
        } else if (
          node.type === 'CallExpression' &&
          node.callee?.type === 'Identifier' &&
          sqlSinkFns.has(node.callee.name)
        ) {
          const sinkInfo = sqlSinkFns.get(node.callee.name)!;
          const argNode = node.arguments?.[sinkInfo.paramIndex];
          const line = node.loc?.start.line ?? 1;
          if (!reportedLines.has(line) && argNode) {
            let taintedLine: number | null = null;
            let symName = '';
            if (argNode.type === 'Identifier') {
              taintedLine = lookupTaint(activeScopes, argNode.name);
              symName = argNode.name;
            } else if (isDynamicSqlExpr(argNode)) {
              taintedLine = line;
              symName = node.callee.name;
            }
            if (taintedLine !== null) {
              const origLine = ctx.parsed.lines[line - 1] ?? '';
              reportedLines.add(line);
              taintedMatches.push({
                line,
                column: (node.loc?.start.column ?? 0) + 1,
                codeLine: origLine,
                symbol: symName,
                detail: `الاستعلام "${symName}" بُني بدمج نصي في السطر ${taintedLine} ثم مُرّر إلى الدالة ${node.callee.name}() التي تستدعي .${sinkInfo.sink}()`,
                beforeCode: origLine,
                afterCode: origLine.replace(
                  new RegExp(`\\b${node.callee.name}\\s*\\([^)]*\\)`),
                  `${node.callee.name}(db, "SELECT * FROM users WHERE id = ?", [param])`
                ),
                severityScore: 84,
                severity: 'high',
                confidence: 'medium',
                impact_ar: 'تجاوز المصادقة أو تسريب وتعديل بيانات قاعدة البيانات',
                exploitability: 'high',
                exposure: 'direct',
                exploitScenario_ar: `تمرير استعلام SQL ديناميكي غير معامَل إلى الدالة ${node.callee.name}() يتيح تغيير بنية الاستعلام.`,
              });
            }
          }
        }

        // Traverse child AST nodes in program order
        for (const key of Object.keys(node)) {
          if (key === 'loc' || key === 'start' || key === 'end' || key === 'type') continue;
          const val = node[key];
          if (Array.isArray(val)) {
            for (const item of val) {
              if (item && typeof item.type === 'string') {
                walkScope(item, activeScopes);
              }
            }
          } else if (val && typeof val.type === 'string') {
            walkScope(val, activeScopes);
          }
        }
      };

      if (ctx.parsed.ast) {
        try {
          collectSqlSinkFunctions(ctx.parsed.ast);
          walkScope(ctx.parsed.ast, []);
        } catch {
          // ignore AST traversal edge cases
        }
      }

      return [...direct, ...taintedMatches];
    },
    explain: (m) =>
      m.detail
        ? `في السطر ${m.line}: ${m.detail} دون استخدام معاملات استعلام (placeholders).`
        : `السطر ${m.line} يبني استعلام قاعدة بيانات بدمج نصوص مباشرة أو يستخدم $where.`,
    fix: () =>
      'استخدم الاستعلامات المُعامَلة (Parameterized Queries) باستخدام ? أو $1 مع تمرير القيم في مصفوفة منفصلة، وتجنب $where في MongoDB.',
  },
  {
    id: 'js/weak-hash',
    title_ar: 'استخدام خوارزمية تجزئة ضعيفة (MD5 / SHA1)',
    category: 'security',
    kind: 'vulnerability',
    languages: ['javascript'],
    defaultSeverity: 'medium',
    defaultScore: 58,
    cwe: 'CWE-328',
    owasp: 'A02:2021 Cryptographic Failures',
    references: ['https://cwe.mitre.org/data/definitions/328.html'],
    detect: (ctx) => {
      const CHECKSUM_HINT = /(?:checksum|etag|fingerprint|cache[_-]?key|content[_-]?hash|file[_-]?hash|digest[_-]?id|\bcrc(?:32)?\b)/i;

      const literalMatches = makeRegexMatches(
        ctx,
        /\b(?:crypto\.)?createHash\s*\(\s*["'`](md5|sha1)["'`]\s*\)/i,
        {
          useNoCommentLines: true,
          score: 58,
          severity: 'medium',
          symbolFrom: (m) => m[1].toUpperCase(),
          impact_ar: 'ضعف مقاومة التصادم وسهولة كسر التجزئات وكلمات المرور',
          exploitability: 'medium',
          exposure: 'local',
          exploitScenario: (_l, m) =>
            `خوارزمية ${m[1].toUpperCase()} مكسورة تشفيريًا وعرضة للتصادم والكسر السريع.`,
          transformAfter: (orig, m) =>
            orig.replace(
              new RegExp(`(["'\`])${m[1]}\\1`, 'i'),
              '"sha256"'
            ),
        }
      )
        .filter((m) => {
          const masked = ctx.parsed.maskedLines[m.line - 1] ?? '';
          const slice = masked.slice(Math.max(0, (m.column ?? 1) - 1));
          return /^(?:crypto\.)?createHash\s*\(/.test(slice);
        })
        .map((m) => {
          const surrounding = [
            ctx.parsed.lines[m.line - 2] ?? '',
            ctx.parsed.lines[m.line - 1] ?? '',
            ctx.parsed.lines[m.line] ?? '',
          ].join(' ');
          if (CHECKSUM_HINT.test(surrounding)) {
            return {
              ...m,
              severity: 'low' as const,
              severityScore: 30,
              confidence: 'low' as const,
            };
          }
          return m;
        });

      const reportedLines = new Set(literalMatches.map((m) => m.line));

      // Non-constant variable passed to createHash(algo) -> low-confidence advisory only
      const dynamicMatches = makeRegexMatches(
        ctx,
        /\b(?:crypto\.)?createHash\s*\(\s*([a-zA-Z_]\w*)\s*\)/,
        {
          useNoCommentLines: true,
          score: 28,
          severity: 'low',
          confidence: 'low',
          symbolFrom: (m) => m[1],
          impact_ar: 'قد تُمرَّر خوارزمية تجزئة ضعيفة مثل MD5 أو SHA1 عند وقت التشغيل',
          exploitability: 'low',
          exposure: 'local',
          exploitScenario: (_l, m) =>
            `المتغير "${m[1]}" غير ثابت عند التحليل الساكن؛ تأكد من عدم السماح بتمرير MD5 أو SHA1.`,
          transformAfter: (orig) => orig,
        }
      ).filter((m) => {
        if (reportedLines.has(m.line)) return false;
        const masked = ctx.parsed.maskedLines[m.line - 1] ?? '';
        const slice = masked.slice(Math.max(0, (m.column ?? 1) - 1));
        return /^(?:crypto\.)?createHash\s*\(/.test(slice);
      });

      return [...literalMatches, ...dynamicMatches];
    },
    explain: (m) =>
      m.confidence === 'low' && m.symbol !== 'MD5' && m.symbol !== 'SHA1'
        ? `يمرّر السطر ${m.line} المتغير غير الثابت "${m.symbol}" إلى createHash()؛ لا يمكن الجزم بقوة الخوارزمية ساكنًا.`
        : `يستخدم السطر ${m.line} خوارزمية ${m.symbol} عبر createHash() وهي غير آمنة للاستخدامات التشفيرية.`,
    fix: () =>
      'استبدلها بـ sha256 للتحقق من سلامة البيانات، واستخدم bcrypt أو argon2 أو scrypt لتخزين كلمات المرور.',
  },
  {
    id: 'js/insecure-random',
    title_ar: 'استخدام Math.random() لأغراض أمنية',
    category: 'security',
    kind: 'vulnerability',
    languages: ['javascript'],
    defaultSeverity: 'medium',
    defaultScore: 54,
    cwe: 'CWE-338',
    owasp: 'A02:2021 Cryptographic Failures',
    detect: (ctx) =>
      makeRegexMatches(
        ctx,
        /\b(?:token|secret|password|key|otp|nonce|session|id)\w*\s*=.*Math\.random\s*\(/i,
        {
          useNoCommentLines: true,
          score: 54,
          severity: 'medium',
          impact_ar: 'توقع التوكنات أو المعرفات الأمنية بسهولة',
          exploitability: 'medium',
          exposure: 'indirect',
          exploitScenario: () => 'Math.random() غير آمنة تشفيريًا ولا تصلح لتوليد مفاتيح أو رموز تحقق.',
          transformAfter: () => 'const token = crypto.randomUUID();',
        }
      ),
    explain: (m) => `السطر ${m.line} يستخدم Math.random() لتوليد قيمة حساسة أمنيًا.`,
    fix: () => 'استخدم crypto.randomUUID() أو crypto.getRandomValues() / crypto.randomBytes().',
  },
  {
    id: 'js/hardcoded-secret',
    title_ar: 'سر أو مفتاح API مكتوب داخل الكود',
    category: 'security',
    kind: 'vulnerability',
    languages: ['javascript'],
    defaultSeverity: 'high',
    defaultScore: 78,
    cwe: 'CWE-798',
    owasp: 'A07:2021 Identification and Authentication Failures',
    detect: (ctx) =>
      makeRegexMatches(
        ctx,
        /\b(password|passwd|jwtSecret|secretKey|apiKey|api_key|accessToken|privateKey)\s*[:=]\s*["'`]([^"'`]{8,})["'`]/i,
        {
          useNoCommentLines: true,
          score: 78,
          severity: 'high',
          confidence: 'medium',
          symbolFrom: (m) => m[1],
          filter: (_o, m) => !/^(?:your_|example|changeme|placeholder|test|dummy)/i.test(m[2]),
          impact_ar: 'انكشاف مفاتيح الوصول أو كلمات المرور',
          exploitability: 'medium',
          exposure: 'indirect',
          exploitScenario: () => 'أي شخص يطلع على الكود المصدري أو حزمة الواجهة يستطيع استخراج المفتاح الثابت.',
          transformAfter: (orig, m) =>
            orig.replace(/[:=]\s*["'`][^"'`]+["'`]/, `= process.env.${m[1].toUpperCase()}`),
        }
      ),
    explain: (m) => `المتغير "${m.symbol}" في السطر ${m.line} يحمل قيمة سرية ثابتة داخل الكود.`,
    fix: () => 'انقل الأسرار إلى متغيرات بيئة على الخادم (process.env) ولا تُضمّنها في كود الواجهة.',
  },
  {
    id: 'js/cors-wildcard',
    title_ar: 'إعداد CORS مفتوح للجميع (*)',
    category: 'security',
    kind: 'vulnerability',
    languages: ['javascript'],
    defaultSeverity: 'medium',
    defaultScore: 58,
    cwe: 'CWE-942',
    owasp: 'A05:2021 Security Misconfiguration',
    detect: (ctx) =>
      makeRegexMatches(
        ctx,
        /(?:Access-Control-Allow-Origin["']?\s*[,:]\s*["']\*["']|\borigin\s*:\s*["']\*["'])/,
        {
          useNoCommentLines: true,
          score: 58,
          severity: 'medium',
          impact_ar: 'السماح لأي موقع خارجي بقراءة استجابات الواجهة البرمجية',
          exploitability: 'medium',
          exposure: 'direct',
          exploitScenario: () => 'استخدام * في سياسة CORS يسمح لنطاقات غير موثوقة بالوصول إلى موارد قد تكون حساسة.',
          transformAfter: (orig) => orig.replace(/["']\*["']/, '"https://trusted.example.com"'),
        }
      ),
    explain: (m) => `السطر ${m.line} يضبط CORS للسماح لجميع النطاقات عبر '*'.`,
    fix: () => 'حدّد قائمة نطاقات موثوقة صريحة بدل العلامة النجمية *.',
  },
  {
    id: 'js/tls-reject-unauthorized',
    title_ar: 'تعطيل التحقق من شهادة TLS (rejectUnauthorized: false)',
    category: 'security',
    kind: 'vulnerability',
    languages: ['javascript'],
    defaultSeverity: 'high',
    defaultScore: 74,
    cwe: 'CWE-295',
    owasp: 'A02:2021 Cryptographic Failures',
    detect: (ctx) =>
      makeRegexMatches(ctx, /\brejectUnauthorized\s*:\s*false\b/, {
        score: 74,
        severity: 'high',
        impact_ar: 'قبول شهادات مزورة والتعرض لهجوم رجل في المنتصف',
        exploitability: 'medium',
        exposure: 'direct',
        exploitScenario: () => 'تعطيل التحقق من TLS يوقف حماية هوية الخادم أثناء الاتصال.',
        transformAfter: (orig) => orig.replace(/false/, 'true'),
      }),
    explain: (m) => `السطر ${m.line} يعطّل التحقق من صحة شهادات TLS.`,
    fix: () => 'غيّر القيمة إلى true ووفّر شهادة CA صالحة في بيئات الاختبار.',
  },
  {
    id: 'js/postmessage-no-origin',
    title_ar: 'استقبال postMessage دون التحقق من origin',
    category: 'security',
    kind: 'vulnerability',
    languages: ['javascript'],
    defaultSeverity: 'medium',
    defaultScore: 60,
    cwe: 'CWE-346',
    owasp: 'A01:2021 Broken Access Control',
    detect: (ctx) =>
      makeRegexMatches(ctx, /addEventListener\s*\(\s*["']message["']/, {
        useNoCommentLines: true,
        score: 60,
        severity: 'medium',
        confidence: 'medium',
        filter: (_o, _m, idx) => {
          const windowSlice = ctx.parsed.lines.slice(idx, idx + 6).join('\n');
          return !/\.origin\b/.test(windowSlice);
        },
        impact_ar: 'قبول رسائل ضارة من أي نافذة أو إطار خارجي',
        exploitability: 'medium',
        exposure: 'direct',
        exploitScenario: () => 'أي صفحة خارجية تستطيع إرسال رسالة إلى مستمع message غير محمي.',
        transformAfter: (orig) =>
          `${orig}\n  if (event.origin !== "https://trusted.example.com") return;`,
      }),
    explain: (m) => `مستمع message في السطر ${m.line} لا يتحقق من event.origin.`,
    fix: () => 'تحقّق دائمًا من event.origin مقابل النطاق الموثوق قبل معالجة event.data.',
  },
  {
    id: 'js/localstorage-sensitive',
    title_ar: 'تخزين بيانات حساسة في localStorage',
    category: 'security',
    kind: 'vulnerability',
    languages: ['javascript'],
    defaultSeverity: 'medium',
    defaultScore: 56,
    cwe: 'CWE-922',
    owasp: 'A02:2021 Cryptographic Failures',
    detect: (ctx) =>
      makeRegexMatches(
        ctx,
        /\blocalStorage\.setItem\s*\(\s*["'`][^"'`]*(?:token|jwt|password|secret|auth)[^"'`]*["'`]/i,
        {
          useNoCommentLines: true,
          score: 56,
          severity: 'medium',
          impact_ar: 'سرقة رمز الجلسة عند وقوع أي ثغرة XSS',
          exploitability: 'medium',
          exposure: 'indirect',
          exploitScenario: () => 'بيانات localStorage متاحة لأي كود JavaScript يعمل داخل نفس النطاق.',
          transformAfter: () => '// استخدم HttpOnly + Secure + SameSite cookie من الخادم بدل localStorage',
        }
      ),
    explain: (m) => `السطر ${m.line} يخزّن رمز مصادقة أو سرًا داخل localStorage.`,
    fix: () => 'خزّن رموز الجلسة في Cookies بخصائص HttpOnly وSecure وSameSite.',
  },

  // ---------- Logic & Quality ----------
  {
    id: 'js/loose-equality',
    title_ar: 'مقارنة غير صارمة (== بدل ===)',
    category: 'logic',
    kind: 'bug',
    languages: ['javascript'],
    defaultSeverity: 'info',
    defaultScore: 18,
    detect: (ctx) =>
      makeRegexMatches(ctx, /(?<![=!])(?:==|!=)(?!=)/, {
        score: 18,
        severity: 'info',
        impact_ar: 'تحويل ضمني غير متوقع بين الأنواع',
        transformAfter: (orig) =>
          orig.replace(/(?<![=!])==(?!=)/, '===').replace(/(?<![=!])!=(?!=)/, '!=='),
      }),
    explain: (m) => `السطر ${m.line} يستخدم مقارنة غير صارمة (== أو !=) تسمح بالتحويل الضمني للأنواع.`,
    fix: () => 'استخدم === و!== للمقارنة الصارمة بين القيمة والنوع.',
  },
  {
    id: 'js/assign-in-condition',
    title_ar: 'عملية إسناد (=) داخل شرط if/while',
    category: 'logic',
    kind: 'bug',
    languages: ['javascript'],
    defaultSeverity: 'medium',
    defaultScore: 40,
    detect: (ctx) =>
      makeRegexMatches(ctx, /\b(?:if|while)\s*\([^=<>!()]*[^=<>!]=[^=]/, {
        score: 40,
        severity: 'medium',
        impact_ar: 'تحقق الشرط أو عدم تحققه بشكل خاطئ دائمًا',
        transformAfter: (orig) => orig.replace(/([^=<>!])=([^=])/, '$1===$2'),
      }),
    explain: (m) => `السطر ${m.line} يحتوي على إسناد (=) داخل عبارة شرطية بدل المقارنة (===).`,
    fix: () => 'استخدم === للمقارنة أو افصل الإسناد خارج الشرط إذا كان مقصودًا.',
  },
  {
    id: 'js/nan-comparison',
    title_ar: 'مقارنة خاطئة مع NaN (دائمًا false)',
    category: 'logic',
    kind: 'bug',
    languages: ['javascript'],
    defaultSeverity: 'low',
    defaultScore: 30,
    detect: (ctx) =>
      makeRegexMatches(ctx, /(?:===?|!==?)\s*NaN\b|\bNaN\s*(?:===?|!==?)/, {
        score: 30,
        severity: 'low',
        impact_ar: 'الشرط لا يتحقق أبدًا لأن NaN لا تساوي نفسها',
        transformAfter: (orig) =>
          orig.replace(/(\w+)\s*===?\s*NaN/, 'Number.isNaN($1)'),
      }),
    explain: (m) => `السطر ${m.line} يقارن مباشرة مع NaN، وهذا يعيد false دائمًا في JavaScript.`,
    fix: () => 'استخدم Number.isNaN(value) للتحقق الصحيح من NaN.',
  },
  {
    id: 'js/parseint-no-radix',
    title_ar: 'استدعاء parseInt() دون تحديد الأساس (radix)',
    category: 'logic',
    kind: 'bug',
    languages: ['javascript'],
    defaultSeverity: 'info',
    defaultScore: 16,
    detect: (ctx) =>
      makeRegexMatches(ctx, /\bparseInt\s*\(\s*[^,)]+\s*\)/, {
        score: 16,
        severity: 'info',
        impact_ar: 'احتمال تفسير الرقم بنظام غير عشري في بيئات أو صيغ معينة',
        transformAfter: (orig) =>
          orig.replace(/\bparseInt\s*\(\s*([^,)]+)\s*\)/, 'parseInt($1, 10)'),
      }),
    explain: (m) => `السطر ${m.line} يستدعي parseInt() بمعامل واحد فقط دون تحديد الأساس 10.`,
    fix: () => 'مرّر الأساس صراحة مثل parseInt(str, 10).',
  },
  {
    id: 'js/async-foreach',
    title_ar: 'استخدام async داخل forEach (لا ينتظر الوعود)',
    category: 'logic',
    kind: 'bug',
    languages: ['javascript'],
    defaultSeverity: 'medium',
    defaultScore: 36,
    detect: (ctx) =>
      makeRegexMatches(ctx, /\.forEach\s*\(\s*async\b/, {
        score: 36,
        severity: 'medium',
        impact_ar: 'تنفيذ غير متزامن خارج الترتيب وعدم انتظار اكتمال العمليات',
        transformAfter: (orig) =>
          orig.replace(/(\w+)\.forEach\s*\(\s*async\s*\(([^)]*)\)\s*=>/, 'for (const $2 of $1)'),
      }),
    explain: (m) => `forEach في السطر ${m.line} تتجاهل Promise المرجَع من الدالة async.`,
    fix: () => 'استخدم حلقة for..of مع await أو Promise.all(arr.map(async ...)).',
  },
  {
    id: 'js/prefer-let-const',
    title_ar: 'استخدام var بدل let أو const',
    category: 'quality',
    kind: 'bug',
    languages: ['javascript'],
    defaultSeverity: 'info',
    defaultScore: 12,
    detect: (ctx) =>
      makeRegexMatches(ctx, /^\s*var\s+[a-zA-Z_$][\w$]*/, {
        score: 12,
        severity: 'info',
        impact_ar: 'نطاق دالة قديم (hoisting) يسهل حدوث أخطاء تظليل المتغيرات',
        transformAfter: (orig) => orig.replace(/^(\s*)var\b/, '$1let'),
      }),
    explain: (m) => `السطر ${m.line} يصرّح عن متغير باستخدام var بدل let أو const.`,
    fix: () => 'استخدم const للقيم الثابتة وlet للقيم التي تتغير.',
  },
];
