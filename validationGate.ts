import type {
  Finding,
  SupportedLanguage,
  ValidationDrop,
} from './types';

const FOREIGN_TEMPLATE_SIGNATURES: Array<{
  pattern: RegExp;
  label: string;
  notIn?: SupportedLanguage[];
}> = [
  { pattern: /\bif\s*\(\s*isAuth\s*\)/, label: 'قالب JavaScript مسرب (isAuth)' },
  { pattern: /\bgrantAccess\s*\(/, label: 'قالب مسرب (grantAccess)' },
  {
    pattern: /كتلة شرطية غير مغلقة تنفذ شيفرة حساسة/,
    label: 'وصف قالب مسرب لا يطابق السطر',
  },
];

const CROSS_LANG_FIX_CHECKS: Record<SupportedLanguage, Array<{ pattern: RegExp; label: string }>> = {
  python: [
    { pattern: /\bconsole\.log\s*\(/, label: 'مثال إصلاح JavaScript داخل ملف Python' },
    { pattern: /\b(?:const|let|var)\s+\w+\s*=/, label: 'تصريح متغير JavaScript داخل ملف Python' },
    { pattern: /\bstd::cout\b/, label: 'مثال إصلاح C++ داخل ملف Python' },
    { pattern: /\bprintf\s*\(\s*"%s"/, label: 'مثال إصلاح C داخل ملف Python' },
  ],
  javascript: [
    { pattern: /\bdef\s+\w+\s*\(.*\)\s*:/, label: 'تعريف دالة Python داخل ملف JavaScript' },
    { pattern: /\bstd::cout\b/, label: 'مثال إصلاح C++ داخل ملف JavaScript' },
    { pattern: /\bwith\s+open\s*\(/, label: 'مثال إصلاح Python داخل ملف JavaScript' },
  ],
  c: [
    { pattern: /\bconsole\.log\s*\(/, label: 'مثال إصلاح JavaScript داخل ملف C' },
    { pattern: /\bwith\s+open\s*\(/, label: 'مثال إصلاح Python داخل ملف C' },
  ],
  cpp: [
    { pattern: /\bconsole\.log\s*\(/, label: 'مثال إصلاح JavaScript داخل ملف C++' },
    { pattern: /\bwith\s+open\s*\(/, label: 'مثال إصلاح Python داخل ملف C++' },
  ],
};

/**
 * Validates every finding before it can appear in the UI, history, or exported report.
 * Drops any finding that fails ground-truth line checks, language matching, or template leakage checks.
 */
export function runValidationGate(
  candidates: Finding[],
  fileLines: string[],
  fileLanguage: SupportedLanguage
): { accepted: Finding[]; drops: ValidationDrop[] } {
  const accepted: Finding[] = [];
  const drops: ValidationDrop[] = [];
  const fileJoined = fileLines.join('\n');

  for (const raw of candidates) {
    // 1. Line bounds check
    if (raw.line < 1 || raw.line > fileLines.length) {
      drops.push({
        ruleId: raw.ruleId,
        fileName: raw.fileName,
        line: raw.line,
        reason: `رقم السطر ${raw.line} خارج نطاق الملف (1–${fileLines.length}).`,
      });
      continue;
    }

    // 2. Quoted line must exist verbatim at that line
    const actualLine = fileLines[raw.line - 1] ?? '';
    if (raw.codeLine.trim() !== actualLine.trim()) {
      drops.push({
        ruleId: raw.ruleId,
        fileName: raw.fileName,
        line: raw.line,
        reason: 'السطر المقتبس لا يطابق المحتوى الفعلي للملف عند رقم السطر المذكور.',
      });
      continue;
    }

    // 3. Language of fix must equal file language
    if (raw.language !== fileLanguage || raw.fixLanguage !== fileLanguage) {
      drops.push({
        ruleId: raw.ruleId,
        fileName: raw.fileName,
        line: raw.line,
        reason: `عدم تطابق لغة الإصلاح (${raw.fixLanguage}) مع لغة الملف (${fileLanguage}).`,
      });
      continue;
    }

    // 4. beforeCode must contain the actual offending line
    if (!raw.beforeCode.includes(actualLine.trim()) && actualLine.trim().length > 0) {
      drops.push({
        ruleId: raw.ruleId,
        fileName: raw.fileName,
        line: raw.line,
        reason: 'مثال "قبل الإصلاح" لا يتضمن السطر الفعلي المصاب.',
      });
      continue;
    }

    // 5. Foreign leaked templates check (unless literally present in user's file)
    let leaked = false;
    for (const sig of FOREIGN_TEMPLATE_SIGNATURES) {
      if (
        (sig.pattern.test(raw.afterCode) ||
          sig.pattern.test(raw.explanation_ar) ||
          sig.pattern.test(raw.exploitScenario_ar ?? '')) &&
        !sig.pattern.test(fileJoined)
      ) {
        drops.push({
          ruleId: raw.ruleId,
          fileName: raw.fileName,
          line: raw.line,
          reason: sig.label,
        });
        leaked = true;
        break;
      }
    }
    if (leaked) continue;

    for (const check of CROSS_LANG_FIX_CHECKS[fileLanguage]) {
      if (check.pattern.test(raw.afterCode) && !check.pattern.test(fileJoined)) {
        drops.push({
          ruleId: raw.ruleId,
          fileName: raw.fileName,
          line: raw.line,
          reason: check.label,
        });
        leaked = true;
        break;
      }
    }
    if (leaked) continue;

    // 6. Strict Bug vs Vulnerability separation & score bounds
    const cleaned: Finding = { ...raw };
    if (cleaned.kind === 'bug') {
      delete cleaned.exploitScenario_ar;
      delete cleaned.exploitability;
      delete cleaned.exposure;
      delete cleaned.cwe;
      delete cleaned.owasp;

      if (cleaned.ruleId === 'core/syntax-error') {
        cleaned.score = Math.max(10, Math.min(25, cleaned.score));
        cleaned.severity = 'low';
        cleaned.impact_ar = 'توقف التشغيل';
      } else if (cleaned.ruleId === 'core/builtin-typo') {
        cleaned.score = Math.max(20, Math.min(40, cleaned.score));
        cleaned.severity = 'low';
      }
    }

    accepted.push(cleaned);
  }

  return { accepted, drops };
}
