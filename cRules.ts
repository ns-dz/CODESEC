import type { RuleDefinition } from '../types';
import { makeRegexMatches } from './helpers';

export const cAndSharedRules: RuleDefinition[] = [
  // ---------- Security & Memory Safety (C & C++) ----------
  {
    id: 'c/banned-gets',
    title_ar: 'استخدام الدالة الخطرة gets() (تجاوز السعة مؤكد)',
    category: 'security',
    kind: 'vulnerability',
    languages: ['c', 'cpp'],
    defaultSeverity: 'critical',
    defaultScore: 95,
    cwe: 'CWE-242',
    references: ['https://cwe.mitre.org/data/definitions/242.html'],
    detect: (ctx) =>
      makeRegexMatches(ctx, /\bgets\s*\(\s*([^)]+)\)/, {
        score: 95,
        severity: 'critical',
        symbolFrom: (m) => m[1].trim(),
        impact_ar: 'تجاوز سعة المكدس (Buffer Overflow) واحتمال تنفيذ كود',
        exploitability: 'high',
        exposure: 'direct',
        exploitScenario: (_l, m) =>
          `الدالة gets(${m[1].trim()}) لا تتحقق من طول الإدخال إطلاقًا، مما يؤدي حتمًا لتجاوز حجم الذاكرة المحجوزة.`,
        transformAfter: (orig, m) =>
          orig.replace(
            /\bgets\s*\(\s*([^)]+)\)/,
            `fgets(${m[1].trim()}, sizeof(${m[1].trim()}), stdin)`
          ),
      }),
    explain: (m) =>
      `يستدعي السطر ${m.line} الدالة gets() المحذوفة من معيار C11 لعدم إمكانية استخدامها بأمان.`,
    fix: (m) =>
      `استبدل gets(${m.symbol}) بـ fgets(${m.symbol}, sizeof(${m.symbol}), stdin).`,
  },
  {
    id: 'c/buffer-overflow-strcpy',
    title_ar: 'دالة نسخ سلاسل غير محدودة الطول (strcpy / strcat / sprintf)',
    category: 'security',
    kind: 'vulnerability',
    languages: ['c', 'cpp'],
    defaultSeverity: 'high',
    defaultScore: 84,
    cwe: 'CWE-120',
    references: ['https://cwe.mitre.org/data/definitions/120.html'],
    detect: (ctx) =>
      makeRegexMatches(ctx, /\b(strcpy|strcat|sprintf)\s*\(\s*([^,)]+)/, {
        score: 84,
        severity: 'high',
        symbolFrom: (m) => m[1],
        impact_ar: 'الكتابة خارج حدود الذاكرة (Buffer Overflow)',
        exploitability: 'high',
        exposure: 'direct',
        exploitScenario: (_l, m) =>
          `تنسخ ${m[1]}() البيانات دون حد أقصى، فإذا تجاوز المصدر حجم الوجهة ${m[2].trim()} يفسد المكدس أو الكومة.`,
        transformAfter: (orig, m) => {
          const buf = m[2].trim();
          if (m[1] === 'sprintf') return orig.replace(/\bsprintf\s*\(\s*[^,]+,/, `snprintf(${buf}, sizeof(${buf}),`);
          if (m[1] === 'strcpy') return orig.replace(/\bstrcpy\s*\(\s*([^,]+),\s*([^)]+)\)/, 'strncpy($1, $2, sizeof($1) - 1)');
          return orig.replace(/\bstrcat\s*\(\s*([^,]+),\s*([^)]+)\)/, 'strncat($1, $2, sizeof($1) - strlen($1) - 1)');
        },
      }),
    explain: (m) => `السطر ${m.line} يستخدم ${m.symbol}() التي لا تقبل حدًا لحجم الذاكرة الوجهة.`,
    fix: (m) =>
      m.symbol === 'sprintf'
        ? 'استخدم snprintf() بتمرير الحجم الأقصى للذاكرة الوجهة.'
        : 'استخدم strncpy/strncat مع ضمان إنهاء السلسلة بـ \\0 (أو std::string في C++).',
  },
  {
    id: 'c/scanf-unbounded',
    title_ar: 'استخدام scanf("%s") دون تحديد الطول الأقصى',
    category: 'security',
    kind: 'vulnerability',
    languages: ['c', 'cpp'],
    defaultSeverity: 'high',
    defaultScore: 76,
    cwe: 'CWE-120',
    detect: (ctx) =>
      makeRegexMatches(ctx, /\bscanf\s*\(\s*"%s"/, {
        useNoCommentLines: true,
        score: 76,
        severity: 'high',
        impact_ar: 'تجاوز سعة الذاكرة عند إدخال نص طويل',
        exploitability: 'high',
        exposure: 'direct',
        exploitScenario: () => 'تقرأ scanf("%s") عددًا غير محدود من المحارف وقد تكتب خارج حدود المصفوفة.',
        transformAfter: (orig) => orig.replace('"%s"', '"%63s"'),
      }),
    explain: (m) => `السطر ${m.line} يستخدم scanf("%s") دون تحديد حد أقصى لطول النص المقروء.`,
    fix: () => 'حدّد عرض الحقل مثل scanf("%63s", buf) لمصفوفة بحجم 64 أو استخدم fgets().',
  },
  {
    id: 'c/format-string',
    title_ar: 'ثغرة سلاسل التنسيق (Format String)',
    category: 'security',
    kind: 'vulnerability',
    languages: ['c', 'cpp'],
    defaultSeverity: 'high',
    defaultScore: 82,
    cwe: 'CWE-134',
    references: ['https://cwe.mitre.org/data/definitions/134.html'],
    detect: (ctx) =>
      makeRegexMatches(ctx, /\bprintf\s*\(\s*([a-zA-Z_]\w*)\s*\)/, {
        score: 82,
        severity: 'high',
        symbolFrom: (m) => m[1],
        impact_ar: 'قراءة أو إفساد ذاكرة المكدس',
        exploitability: 'high',
        exposure: 'direct',
        exploitScenario: (_l, m) =>
          `تمرير المتغير ${m[1]} مباشرة كسلسلة تنسيق يسمح بإدخال محددات مثل %x أو %n.`,
        transformAfter: (orig, m) =>
          orig.replace(/\bprintf\s*\(\s*([a-zA-Z_]\w*)\s*\)/, `printf("%s", ${m[1]})`),
      }),
    explain: (m) => `في السطر ${m.line} يُمرّر المتغير "${m.symbol}" مباشرة كمعامل أول لـ printf().`,
    fix: (m) => `استخدم سلسلة تنسيق ثابتة: printf("%s", ${m.symbol});.`,
  },
  {
    id: 'c/system-popen',
    title_ar: 'استدعاء system() أو popen() (خطر حقن أوامر)',
    category: 'security',
    kind: 'vulnerability',
    languages: ['c', 'cpp'],
    defaultSeverity: 'high',
    defaultScore: 82,
    cwe: 'CWE-78',
    detect: (ctx) =>
      makeRegexMatches(ctx, /\b(?:std::)?(system|popen)\s*\(/, {
        score: 82,
        severity: 'high',
        symbolFrom: (m) => m[1],
        impact_ar: 'تنفيذ أوامر نظام خارجية قد تكون قابلة للحقن',
        exploitability: 'high',
        exposure: 'direct',
        exploitScenario: (_l, m) =>
          `تمرير مدخل غير موثوق إلى ${m[1]}() ينفّذ أوامر إضافية عبر غلاف النظام.`,
        transformAfter: (orig) => `${orig} /* استبدل بـ execve/posix_spawn بدون shell */`,
      }),
    explain: (m) => `السطر ${m.line} يستدعي ${m.symbol}() التي تشغّل غلاف النظام (shell).`,
    fix: () => 'تجنب system()/popen() مع مدخلات خارجية واستخدم execve أو مكتبات النظام المباشرة.',
  },
  {
    id: 'c/insecure-tmp',
    title_ar: 'دالة ملف مؤقت غير آمنة (tmpnam / mktemp)',
    category: 'security',
    kind: 'vulnerability',
    languages: ['c', 'cpp'],
    defaultSeverity: 'medium',
    defaultScore: 56,
    cwe: 'CWE-377',
    detect: (ctx) =>
      makeRegexMatches(ctx, /\b(tmpnam|mktemp)\s*\(/, {
        score: 56,
        severity: 'medium',
        symbolFrom: (m) => m[1],
        impact_ar: 'حالة سباق (TOCTOU) واستبدال الملف المؤقت',
        exploitability: 'medium',
        exposure: 'local',
        exploitScenario: () => 'يمكن لمهاجم محلي إنشاء ملف بنفس الاسم بين توليد الاسم وفتحه.',
        transformAfter: (orig, m) =>
          orig.replace(new RegExp(`\\b${m[1]}\\s*\\(`), 'mkstemp('),
      }),
    explain: (m) => `السطر ${m.line} يستخدم ${m.symbol}() غير الآمنة ضد حالات السباق.`,
    fix: () => 'استخدم mkstemp() أو tmpfile() لإنشاء وفتح الملف المؤقت في خطوة ذرية واحدة.',
  },
  {
    id: 'c/weak-rand',
    title_ar: 'استخدام rand() لأغراض أمنية',
    category: 'security',
    kind: 'vulnerability',
    languages: ['c', 'cpp'],
    defaultSeverity: 'medium',
    defaultScore: 52,
    cwe: 'CWE-338',
    detect: (ctx) =>
      makeRegexMatches(
        ctx,
        /\b(?:token|secret|key|password|otp|nonce|salt)\w*\s*=.*\b(?:std::)?rand\s*\(/i,
        {
          useNoCommentLines: true,
          score: 52,
          severity: 'medium',
          impact_ar: 'مولّد أرقام عشوائية ضعيف قابل للتنبؤ',
          exploitability: 'medium',
          exposure: 'indirect',
          exploitScenario: () => 'rand() لا توفر عشوائية تشفيرية وتُنتج تسلسلًا متوقعًا.',
          transformAfter: (orig) => `${orig} /* استخدم getrandom() أو OpenSSL RAND_bytes */`,
        }
      ),
    explain: (m) => `السطر ${m.line} يولّد قيمة أمنية باستخدام rand() غير التشفيرية.`,
    fix: () => 'استخدم getrandom() على Linux أو CryptGenRandom/BCryptGenRandom على Windows.',
  },
  {
    id: 'c/use-after-free',
    title_ar: 'احتمال استخدام ذاكرة بعد تحريرها (Use-After-Free)',
    category: 'resource',
    kind: 'bug',
    languages: ['c', 'cpp'],
    defaultSeverity: 'high',
    defaultScore: 68,
    detect(ctx) {
      const results = [];
      const freed = new Map<string, { line: number; depth: number }>();
      let braceDepth = 0;

      const clearAtOrBelow = (minDepth: number) => {
        for (const [ptr, info] of freed.entries()) {
          if (info.depth >= minDepth) {
            freed.delete(ptr);
          }
        }
      };

      for (let i = 0; i < ctx.parsed.maskedLines.length; i++) {
        const line = ctx.parsed.maskedLines[i];
        const orig = ctx.parsed.lines[i] ?? '';

        type Ev =
          | { idx: number; kind: 'open' | 'close' | 'term' | 'else' }
          | { idx: number; kind: 'free' | 'reset' | 'use'; ptr: string };

        const events: Ev[] = [];

        for (let c = 0; c < line.length; c++) {
          if (line[c] === '{') events.push({ idx: c, kind: 'open' });
          else if (line[c] === '}') events.push({ idx: c, kind: 'close' });
        }

        for (const m of line.matchAll(
          /\b(?:return|break|continue|goto)\b|\b(?:exit|abort)\s*\(/g
        )) {
          events.push({ idx: m.index ?? 0, kind: 'term' });
        }

        for (const m of line.matchAll(/\belse\b/g)) {
          events.push({ idx: m.index ?? 0, kind: 'else' });
        }

        for (const m of line.matchAll(/\bfree\s*\(\s*([a-zA-Z_]\w*)\s*\)/g)) {
          events.push({ idx: m.index ?? 0, kind: 'free', ptr: m[1] });
        }

        // Direct pointer reassignment (exclude *p = ..., ==, !=, <=, >=, compound ops)
        for (const m of line.matchAll(/\b([a-zA-Z_]\w*)\s*=(?!=)\s*([^;]*)/g)) {
          const idx = m.index ?? 0;
          const before = line.slice(0, idx).trimEnd();
          if (before.endsWith('*') || /[=!<>+\-*/%&|^]$/.test(before)) continue;
          const ptr = m[1];
          const rhs = (m[2] ?? '').trim();
          if (ptr === 'if' || ptr === 'while' || ptr === 'for' || ptr === 'switch') continue;
          if (!rhs || rhs === ptr) continue;
          events.push({ idx, kind: 'reset', ptr });
        }

        // Dereference / read uses
        for (const m of line.matchAll(/\*\s*([a-zA-Z_]\w*)\b|\b([a-zA-Z_]\w*)\s*(?:->|\[)/g)) {
          const idx = m.index ?? 0;
          const ptr = m[1] ?? m[2];
          if (!ptr) continue;
          // Skip C parameter/declaration types like "void *p" or "char *p ="
          const before = line.slice(0, idx).trimEnd();
          if (m[1] && /\b(?:void|char|int|long|short|float|double|unsigned|signed|struct|const|auto|size_t)\s*$/.test(before)) {
            continue;
          }
          events.push({ idx, kind: 'use', ptr });
        }

        // printf(..., p)
        for (const m of line.matchAll(/\bprintf\s*\(([^;]*)\)/g)) {
          const baseIdx = m.index ?? 0;
          const args = m[1] ?? '';
          for (const am of args.matchAll(/\b([a-zA-Z_]\w*)\b/g)) {
            events.push({ idx: baseIdx + (am.index ?? 0), kind: 'use', ptr: am[1] });
          }
        }

        events.sort((a, b) => a.idx - b.idx);

        for (const ev of events) {
          if (ev.kind === 'open') {
            braceDepth++;
          } else if (ev.kind === 'close') {
            clearAtOrBelow(braceDepth);
            braceDepth = Math.max(0, braceDepth - 1);
          } else if (ev.kind === 'term') {
            clearAtOrBelow(braceDepth);
          } else if (ev.kind === 'else') {
            clearAtOrBelow(braceDepth);
          } else if (ev.kind === 'reset') {
            freed.delete(ev.ptr);
          } else if (ev.kind === 'free') {
            freed.set(ev.ptr, { line: i + 1, depth: braceDepth });
          } else if (ev.kind === 'use') {
            const info = freed.get(ev.ptr);
            if (info) {
              results.push({
                line: i + 1,
                column: ev.idx + 1,
                codeLine: orig,
                symbol: ev.ptr,
                beforeCode: orig,
                afterCode: `// بعد free(${ev.ptr}) في السطر ${info.line} لا تستخدم المؤشر واضبطه على NULL`,
                severityScore: 68,
                severity: 'high' as const,
                confidence: 'medium' as const,
                impact_ar: 'سلوك غير معرّف وتعطل البرنامج أو فساد الذاكرة',
                meta: { freeLine: info.line },
              });
              freed.delete(ev.ptr);
            }
          }
        }
      }
      return results;
    },
    explain: (m) =>
      `يُستخدم المؤشر "${m.symbol}" في السطر ${m.line} بعد تحريره في السطر ${m.meta?.freeLine}.`,
    fix: (m) => `اضبط ${m.symbol} = NULL فورًا بعد free(${m.symbol}) وتجنّب استخدامه لاحقًا.`,
  },
  {
    id: 'c/double-free',
    title_ar: 'تحرير مزدوج للذاكرة (Double Free)',
    category: 'security',
    kind: 'vulnerability',
    languages: ['c', 'cpp'],
    defaultSeverity: 'high',
    defaultScore: 84,
    cwe: 'CWE-415',
    references: ['https://cwe.mitre.org/data/definitions/415.html'],
    detect(ctx) {
      const results = [];
      const freed = new Map<string, { line: number; depth: number; inLoop: boolean }>();
      const loopDepths = new Set<number>();
      const assignedInLoop = new Map<number, Set<string>>();
      let braceDepth = 0;
      let pendingLoop = false;
      let pendingDo = false;
      const doDepths = new Set<number>();
      let sawGotoInFn = false;

      const clearAtOrBelow = (minDepth: number) => {
        for (const [ptr, info] of freed.entries()) {
          if (info.depth >= minDepth) {
            freed.delete(ptr);
          }
        }
      };

      const makeFinding = (
        lineIdx: number,
        colIdx: number,
        ptr: string,
        firstFree: number,
        confidence: 'high' | 'low',
        loopCase: boolean
      ) => {
        const orig = ctx.parsed.lines[lineIdx] ?? '';
        const score = confidence === 'low' ? 68 : 84;
        return {
          line: lineIdx + 1,
          column: colIdx + 1,
          codeLine: orig,
          symbol: ptr,
          beforeCode: orig,
          afterCode: orig.includes(`free(${ptr})`)
            ? orig
                .replace(
                  new RegExp(
                    `\\bfree\\s*\\(\\s*${ptr}\\s*\\)\\s*;\\s*free\\s*\\(\\s*${ptr}\\s*\\)\\s*;`
                  ),
                  `free(${ptr}); ${ptr} = NULL;`
                )
                .replace(
                  new RegExp(`^\\s*free\\s*\\(\\s*${ptr}\\s*\\)\\s*;\\s*$`),
                  `${ptr} = NULL;`
                )
            : `${ptr} = NULL;`,
          severityScore: score,
          severity: 'high' as const,
          confidence,
          exploitability: 'medium' as const,
          exposure: 'local' as const,
          exploitScenario_ar: loopCase
            ? `استدعاء free(${ptr}) داخل حلقة دون إعادة إسناد أو ضبطه على NULL أو الخروج بـ break قد يؤدي إلى تحرير مزدوج وفساد الكومة.`
            : `استدعاء free(${ptr}) مرتين يفسد بنية إدارة الذاكرة (heap) وقد يسبب تعطل التطبيق أو استغلالًا للذاكرة.`,
          impact_ar: 'فساد الكومة (Heap Corruption) وتعطل البرنامج أو تنفيذ شيفرة',
          meta: { firstFree, loopCase },
        };
      };

      for (let i = 0; i < ctx.parsed.maskedLines.length; i++) {
        const line = ctx.parsed.maskedLines[i];
        const trimmedLine = line.trim();

        // Clear stale pendingLoop if the current non-empty line doesn't open a block
        if (pendingLoop && trimmedLine && !trimmedLine.startsWith('{')) {
          pendingLoop = false;
          pendingDo = false;
        }

        // Detect loop header preceding '{' (same line or next line)
        const loopHeaderRe = /\b(?:for|while)\s*\((?:[^()]*|\([^()]*\))*\)\s*(\{)?\s*$/;
        const doHeaderRe = /\bdo\s*(\{)?\s*$/;
        const isDoWhileZeroEnd = /\}\s*while\s*\(/.test(line);

        if (!isDoWhileZeroEnd && (loopHeaderRe.test(line) || doHeaderRe.test(line))) {
          pendingLoop = true;
          if (doHeaderRe.test(line)) pendingDo = true;
        }

        type Ev =
          | { idx: number; kind: 'open' | 'close' | 'term' | 'else' | 'goto'; isLoop?: boolean; isDo?: boolean }
          | { idx: number; kind: 'free' | 'reset'; ptr: string };

        const events: Ev[] = [];

        for (let c = 0; c < line.length; c++) {
          if (line[c] === '{') {
            const prefix = line.slice(0, c);
            const inlineLoop =
              /\b(?:for|while)\s*\((?:[^()]*|\([^()]*\))*\)\s*$/.test(prefix) &&
              !/\}\s*while\s*\(/.test(prefix);
            const inlineDo = /\bdo\s*$/.test(prefix);
            events.push({
              idx: c,
              kind: 'open',
              isLoop: inlineLoop || inlineDo,
              isDo: inlineDo,
            });
          } else if (line[c] === '}') {
            events.push({ idx: c, kind: 'close' });
          }
        }

        for (const m of line.matchAll(
          /\b(?:return|break|continue)\b|\b(?:exit|abort)\s*\(/g
        )) {
          events.push({ idx: m.index ?? 0, kind: 'term' });
        }

        for (const m of line.matchAll(/\bgoto\b/g)) {
          events.push({ idx: m.index ?? 0, kind: 'goto' });
        }

        for (const m of line.matchAll(/\belse\b/g)) {
          events.push({ idx: m.index ?? 0, kind: 'else' });
        }

        for (const m of line.matchAll(/\bfree\s*\(\s*([a-zA-Z_]\w*)\s*\)/g)) {
          events.push({ idx: m.index ?? 0, kind: 'free', ptr: m[1] });
        }

        // Direct pointer reassignment (p = NULL, p = nullptr, p = 0, p = malloc(...), p = q)
        for (const m of line.matchAll(/\b([a-zA-Z_]\w*)\s*=(?!=)\s*([^;]*)/g)) {
          const idx = m.index ?? 0;
          const before = line.slice(0, idx).trimEnd();
          if (before.endsWith('*') || /[=!<>+\-*/%&|^]$/.test(before)) continue;
          const ptr = m[1];
          const rhs = (m[2] ?? '').trim();
          if (ptr === 'if' || ptr === 'while' || ptr === 'for' || ptr === 'switch') continue;
          if (!rhs || rhs === ptr) continue;
          events.push({ idx, kind: 'reset', ptr });
        }

        events.sort((a, b) => a.idx - b.idx);

        for (const ev of events) {
          if (ev.kind === 'open') {
            braceDepth++;
            if (ev.isLoop || pendingLoop) {
              loopDepths.add(braceDepth);
              assignedInLoop.set(braceDepth, new Set<string>());
              if (ev.isDo || pendingDo) {
                doDepths.add(braceDepth);
              }
              pendingLoop = false;
              pendingDo = false;
            }
          } else if (ev.kind === 'close') {
            const closingDepth = braceDepth;
            if (loopDepths.has(closingDepth)) {
              const trailing = line.slice(ev.idx + 1);
              const isDoWhileZero =
                doDepths.has(closingDepth) && /\bwhile\s*\(\s*0\s*\)/.test(trailing);
              const reassigned = assignedInLoop.get(closingDepth) ?? new Set<string>();
              if (!isDoWhileZero) {
                for (const [ptr, info] of freed.entries()) {
                  if (info.depth === closingDepth && !reassigned.has(ptr)) {
                    results.push(makeFinding(info.line - 1, 0, ptr, info.line, 'low', true));
                  }
                }
              }
              loopDepths.delete(closingDepth);
              assignedInLoop.delete(closingDepth);
              doDepths.delete(closingDepth);
            }
            clearAtOrBelow(closingDepth);
            braceDepth = Math.max(0, braceDepth - 1);
            if (braceDepth === 0) {
              freed.clear();
              sawGotoInFn = false;
              pendingLoop = false;
              pendingDo = false;
            }
          } else if (ev.kind === 'goto') {
            sawGotoInFn = true;
            clearAtOrBelow(braceDepth);
          } else if (ev.kind === 'term') {
            clearAtOrBelow(braceDepth);
          } else if (ev.kind === 'else') {
            clearAtOrBelow(braceDepth);
          } else if (ev.kind === 'reset') {
            freed.delete(ev.ptr);
            for (const ld of loopDepths) {
              if (braceDepth >= ld) {
                assignedInLoop.get(ld)?.add(ev.ptr);
              }
            }
          } else if (ev.kind === 'free') {
            const existing = freed.get(ev.ptr);
            if (existing) {
              const ambiguous = sawGotoInFn || loopDepths.size > 0 || existing.inLoop;
              results.push(
                makeFinding(
                  i,
                  ev.idx,
                  ev.ptr,
                  existing.line,
                  ambiguous ? 'low' : 'high',
                  false
                )
              );
            } else {
              freed.set(ev.ptr, {
                line: i + 1,
                depth: braceDepth,
                inLoop: loopDepths.has(braceDepth),
              });
            }
          }
        }
      }

      return results;
    },
    explain: (m) =>
      m.meta?.loopCase
        ? `تم استدعاء free(${m.symbol}) داخل حلقة في السطر ${m.line} دون إعادة إسناد المؤشر أو ضبطه على NULL أو الخروج من الحلقة.`
        : `تم استدعاء free(${m.symbol}) مرتين داخل نفس الدالة (التحرير الأول في السطر ${m.meta?.firstFree} والثاني في السطر ${m.line}) دون ضبط المؤشر على NULL.`,
    fix: (m) =>
      `احذف الاستدعاء المكرر لـ free(${m.symbol}) واضبط ${m.symbol} = NULL فورًا بعد التحرير الأول.`,
  },
  {
    id: 'c/malloc-leak',
    title_ar: 'احتمال تسريب ذاكرة (malloc دون free)',
    category: 'resource',
    kind: 'bug',
    languages: ['c', 'cpp'],
    defaultSeverity: 'medium',
    defaultScore: 44,
    detect(ctx) {
      const hasFree = /\bfree\s*\(/.test(ctx.parsed.maskedCode);
      if (hasFree) return [];
      return makeRegexMatches(ctx, /\b(\w+)\s*=\s*(?:\([^)]*\)\s*)?(?:malloc|calloc)\s*\(/, {
        score: 44,
        severity: 'medium',
        confidence: 'low',
        symbolFrom: (m) => m[1],
        impact_ar: 'استهلاك متزايد للذاكرة مع تكرار التنفيذ',
        transformAfter: (orig, m) => `${orig}\n/* تأكد من استدعاء free(${m[1]}); عند الانتهاء */`,
      });
    },
    explain: (m) =>
      `يحجز السطر ${m.line} ذاكرة ديناميكية للمؤشر "${m.symbol}" ولم يُعثر على free() داخل الملف.`,
    fix: (m) => `أضف free(${m.symbol}); عند انتهاء الحاجة للذاكرة أو استخدم مؤشرًا ذكيًا في C++.`,
  },
  {
    id: 'c/fopen-leak',
    title_ar: 'فتح ملف عبر fopen() دون fclose()',
    category: 'resource',
    kind: 'bug',
    languages: ['c', 'cpp'],
    defaultSeverity: 'low',
    defaultScore: 34,
    detect(ctx) {
      if (/\bfclose\s*\(/.test(ctx.parsed.maskedCode)) return [];
      return makeRegexMatches(ctx, /\b(\w+)\s*=\s*fopen\s*\(/, {
        score: 34,
        severity: 'low',
        confidence: 'medium',
        symbolFrom: (m) => m[1],
        impact_ar: 'تسريب واصفات الملفات عند تكرار الفتح',
        transformAfter: (orig, m) => `${orig}\n/* تأكد من التحقق من NULL ثم fclose(${m[1]}); */`,
      });
    },
    explain: (m) => `السطر ${m.line} يفتح ملفًا في "${m.symbol}" دون استدعاء fclose() في الملف.`,
    fix: (m) => `تحقق من أن ${m.symbol} != NULL وأغلقه باستخدام fclose(${m.symbol});.`,
  },
  {
    id: 'c/assign-in-condition',
    title_ar: 'إسناد (=) داخل شرط if أو while',
    category: 'logic',
    kind: 'bug',
    languages: ['c', 'cpp'],
    defaultSeverity: 'medium',
    defaultScore: 40,
    detect: (ctx) =>
      makeRegexMatches(ctx, /\b(?:if|while)\s*\([^=<>!()]*[^=<>!]=[^=]/, {
        score: 40,
        severity: 'medium',
        impact_ar: 'تنفيذ مسار شرطي خاطئ بشكل غير مقصود',
        transformAfter: (orig) => orig.replace(/([^=<>!])=([^=])/, '$1==$2'),
      }),
    explain: (m) => `السطر ${m.line} يحتوي على '=' بدل '==' داخل عبارة شرطية.`,
    fix: () => 'استبدل "=" بـ "==" إذا كان المقصود هو المقارنة.',
  },
  {
    id: 'c/stray-semicolon',
    title_ar: 'فاصلة منقوطة زائدة بعد if / for / while',
    category: 'logic',
    kind: 'bug',
    languages: ['c', 'cpp'],
    defaultSeverity: 'medium',
    defaultScore: 38,
    detect: (ctx) =>
      makeRegexMatches(ctx, /^\s*(?:if|for|while)\s*\([^)]*\)\s*;\s*$/, {
        score: 38,
        severity: 'medium',
        impact_ar: 'انفصال الكتلة التابعة وتنفيذها دائمًا أو بشكل فارغ',
        transformAfter: (orig) => orig.replace(/\)\s*;\s*$/, ')'),
      }),
    explain: (m) => `السطر ${m.line} ينتهي بفاصلة منقوطة ';' مباشرة بعد الشرط أو الحلقة.`,
    fix: () => 'احذف الفاصلة المنقوطة الزائدة إذا كنت تقصد تنفيذ الكتلة التالية ضمن الشرط/الحلقة.',
  },
  {
    id: 'c/sizeof-pointer',
    title_ar: 'استخدام sizeof على مؤشر بدل المصفوفة',
    category: 'logic',
    kind: 'bug',
    languages: ['c', 'cpp'],
    defaultSeverity: 'low',
    defaultScore: 30,
    detect: (ctx) =>
      makeRegexMatches(ctx, /\bsizeof\s*\(\s*\w+\s*\)/, {
        filter: (_o, m) => {
          const name = m[0].match(/sizeof\s*\(\s*(\w+)\s*\)/)?.[1];
          if (!name) return false;
          return new RegExp(`\\*\\s*${name}\\b`).test(ctx.parsed.maskedCode);
        },
        score: 30,
        severity: 'low',
        confidence: 'medium',
        impact_ar: 'إرجاع حجم المؤشر (4 أو 8 بايت) بدل حجم البيانات الفعلي',
        transformAfter: (orig) => `${orig} /* مرّر الحجم الفعلي للمصفوفة كمعامل منفصل */`,
      }),
    explain: (m) => `السطر ${m.line} يطبق sizeof على متغير مُصرَّح كمؤشر.`,
    fix: () => 'مرّر طول المخزن المؤقت كمعامل size_t منفصل ولا تعتمد على sizeof على مؤشر.',
  },
];
