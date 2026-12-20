import type { RuleDefinition } from '../types';
import { makeRegexMatches } from './helpers';

export const cppRules: RuleDefinition[] = [
  {
    id: 'cpp/new-array-delete-mismatch',
    title_ar: 'عدم تطابق new[] مع delete',
    category: 'resource',
    kind: 'bug',
    languages: ['cpp'],
    defaultSeverity: 'high',
    defaultScore: 62,
    detect(ctx) {
      const results = [];
      const arrays = new Map<string, number>();
      for (let i = 0; i < ctx.parsed.maskedLines.length; i++) {
        const line = ctx.parsed.maskedLines[i];
        const mNew = line.match(/\b(\w+)\s*=\s*new\s+[\w:]+\s*\[/);
        if (mNew) arrays.set(mNew[1], i + 1);
        const mDel = line.match(/\bdelete\s+(\w+)\s*;/);
        if (mDel && arrays.has(mDel[1])) {
          const orig = ctx.parsed.lines[i];
          results.push({
            line: i + 1,
            column: 1,
            codeLine: orig,
            symbol: mDel[1],
            beforeCode: orig,
            afterCode: orig.replace(/\bdelete\s+/, 'delete[] '),
            severityScore: 62,
            severity: 'high' as const,
            confidence: 'high' as const,
            impact_ar: 'سلوك غير معرّف وتسريب ذاكرة عند تحرير مصفوفة بـ delete بدل delete[]',
          });
        }
      }
      return results;
    },
    explain: (m) =>
      `تم تخصيص "${m.symbol}" عبر new[] ولكن تحريره في السطر ${m.line} تم باستخدام delete بدون [].`,
    fix: (m) => `استبدل delete ${m.symbol}; بـ delete[] ${m.symbol}; أو استخدم std::vector.`,
  },
  {
    id: 'cpp/raw-new-raii',
    title_ar: 'استخدام new الخام بدل مؤشر ذكي (RAII)',
    category: 'resource',
    kind: 'bug',
    languages: ['cpp'],
    defaultSeverity: 'low',
    defaultScore: 30,
    detect: (ctx) =>
      makeRegexMatches(ctx, /\bnew\s+([a-zA-Z_][\w:]*)\s*\(/, {
        filter: (_o, _m, idx) => !/(?:unique_ptr|shared_ptr)/.test(ctx.parsed.maskedLines[idx]),
        score: 30,
        severity: 'low',
        confidence: 'medium',
        symbolFrom: (m) => m[1],
        impact_ar: 'احتمال تسريب ذاكرة عند رمي استثناء أو نسيان delete',
        transformAfter: (orig, m) =>
          orig.replace(
            new RegExp(`\\bnew\\s+${m[1]}\\s*\\(([^)]*)\\)`),
            `std::make_unique<${m[1]}>($1)`
          ),
      }),
    explain: (m) => `السطر ${m.line} يخصص كائنًا خامًا باستخدام new ${m.symbol}.`,
    fix: (m) => `استخدم std::make_unique<${m.symbol}>(...) أو std::make_shared لتطبيق RAII.`,
  },
  {
    id: 'cpp/reinterpret-cast',
    title_ar: 'تحويل خطير باستخدام reinterpret_cast',
    category: 'logic',
    kind: 'bug',
    languages: ['cpp'],
    defaultSeverity: 'medium',
    defaultScore: 42,
    detect: (ctx) =>
      makeRegexMatches(ctx, /\breinterpret_cast\s*</, {
        score: 42,
        severity: 'medium',
        impact_ar: 'كسر أمان الأنواع وسلوك غير معرّف (strict aliasing)',
        transformAfter: (orig) => orig.replace(/\breinterpret_cast\s*</, 'static_cast<'),
      }),
    explain: (m) => `السطر ${m.line} يستخدم reinterpret_cast الذي يتجاوز فحص الأنواع.`,
    fix: () => 'استخدم static_cast أو std::bit_cast عند الحاجة لتحويل آمن.',
  },
  {
    id: 'cpp/sql-concat',
    title_ar: 'حقن SQL محتمل ببناء استعلام عبر دمج std::string',
    category: 'security',
    kind: 'vulnerability',
    languages: ['cpp'],
    defaultSeverity: 'high',
    defaultScore: 84,
    cwe: 'CWE-89',
    owasp: 'A03:2021 Injection',
    detect: (ctx) =>
      makeRegexMatches(
        ctx,
        /["']\s*(?:SELECT|INSERT|UPDATE|DELETE)\b[^"']*["']\s*\+/i,
        {
          useNoCommentLines: true,
          score: 84,
          severity: 'high',
          impact_ar: 'تسريب أو تعديل بيانات قاعدة البيانات',
          exploitability: 'high',
          exposure: 'direct',
          exploitScenario: () => 'دمج نصوص غير منقاة في استعلام SQL يسمح بتغيير منطق الاستعلام.',
          transformAfter: (orig) => `${orig} /* استخدم prepared statement مع ربط المعاملات */`,
        }
      ),
    explain: (m) => `السطر ${m.line} يبني استعلام SQL عن طريق دمج النصوص.`,
    fix: () => 'استخدم Prepared Statements (مثل sqlite3_bind_text) بدل دمج السلاسل النصية.',
  },
  {
    id: 'cpp/destructor-throw',
    title_ar: 'رمي استثناء داخل الهدم (destructor)',
    category: 'logic',
    kind: 'bug',
    languages: ['cpp'],
    defaultSeverity: 'high',
    defaultScore: 55,
    detect(ctx) {
      const results = [];
      let inDtor = false;
      let braceDepth = 0;
      for (let i = 0; i < ctx.parsed.maskedLines.length; i++) {
        const line = ctx.parsed.maskedLines[i];
        if (/~\w+\s*\([^)]*\)/.test(line)) {
          inDtor = true;
          braceDepth = 0;
        }
        if (inDtor) {
          for (const ch of line) {
            if (ch === '{') braceDepth++;
            else if (ch === '}') braceDepth--;
          }
          if (/\bthrow\b/.test(line)) {
            const orig = ctx.parsed.lines[i];
            results.push({
              line: i + 1,
              column: 1,
              codeLine: orig,
              beforeCode: orig,
              afterCode: '// تعامل مع الخطأ محليًا داخل الهدم ولا ترمِ استثناءً',
              severityScore: 55,
              severity: 'high' as const,
              confidence: 'high' as const,
              impact_ar: 'استدعاء std::terminate() وإنهاء البرنامج فورًا',
            });
          }
          if (braceDepth <= 0 && line.includes('}')) inDtor = false;
        }
      }
      return results;
    },
    explain: (m) => `السطر ${m.line} يرمي استثناءً داخل دالة الهدم (destructor).`,
    fix: () => 'تجنب رمي الاستثناءات داخل destructor وعلّمه noexcept.',
  },
];
