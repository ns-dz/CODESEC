import {
  C_BUILTINS,
  CPP_BUILTINS,
  JS_BUILTINS,
  PYTHON_BUILTINS,
} from '../builtins';
import { LANGUAGE_LABELS } from '../constants';
import type { RuleDefinition, SupportedLanguage } from '../types';
import { escapeRegExp, findClosestBuiltin } from '../utils';

function getBuiltins(lang: SupportedLanguage): readonly string[] {
  switch (lang) {
    case 'python':
      return PYTHON_BUILTINS;
    case 'javascript':
      return JS_BUILTINS;
    case 'c':
      return C_BUILTINS;
    case 'cpp':
      return CPP_BUILTINS;
  }
}

export const typoBuiltinRule: RuleDefinition = {
  id: 'core/builtin-typo',
  title_ar: 'خطأ إملائي محتمل في اسم دالة مدمجة (NameError)',
  category: 'logic',
  kind: 'bug',
  languages: ['python', 'javascript', 'c', 'cpp'],
  defaultSeverity: 'low',
  defaultScore: 28,
  detect(ctx) {
    const builtins = getBuiltins(ctx.language);
    const matches = [];
    const seen = new Set<string>();

    for (const call of ctx.parsed.scope.undeclaredNames) {
      const key = `${call.line}:${call.name}`;
      if (seen.has(key)) continue;
      const closest = findClosestBuiltin(call.name, builtins, 2);
      if (!closest) continue;
      // Avoid matching names that look like intentionally user-named helpers when distance == 2 and short
      if (closest.distance === 2 && call.name.length <= 4) continue;
      seen.add(key);

      const origLine = ctx.parsed.lines[call.line - 1] ?? '';
      const afterCode = origLine.replace(
        new RegExp(`\\b${escapeRegExp(call.name)}\\b`),
        closest.candidate
      );
      const confidence = closest.distance === 1 ? 'high' : 'medium';
      const score = closest.distance === 1 ? 30 : 24;

      matches.push({
        line: call.line,
        column: call.col,
        codeLine: origLine,
        symbol: call.name,
        suggestedSymbol: closest.candidate,
        beforeCode: origLine,
        afterCode,
        severityScore: score,
        severity: 'low' as const,
        confidence: confidence as 'high' | 'medium',
        impact_ar: 'توقف التشغيل عند استدعاء اسم غير معرّف (NameError / ReferenceError)',
        meta: { distance: closest.distance },
      });
    }
    return matches;
  },
  explain(match, ctx) {
    const langLabel = LANGUAGE_LABELS[ctx.language];
    const errName =
      ctx.language === 'python'
        ? 'NameError'
        : ctx.language === 'javascript'
        ? 'ReferenceError'
        : 'خطأ ربط أو ترجمة (undefined reference)';
    return `تم استدعاء الدالة غير المعرّفة "${match.symbol}" في لغة ${langLabel} عند السطر ${match.line}. المسافة الإملائية (Levenshtein) بينها وبين الدالة المدمجة "${match.suggestedSymbol}" هي ${match.meta?.distance}. هل تقصد: ${match.suggestedSymbol}؟ سيؤدي هذا الخطأ إلى ${errName}.`;
  },
  fix(match, ctx) {
    const langLabel = LANGUAGE_LABELS[ctx.language];
    return `صحّح الاسم من "${match.symbol}" إلى "${match.suggestedSymbol}" في السطر ${match.line} بلغة ${langLabel} (أو عرّف دالة باسم "${match.symbol}" إذا كان الاسم مقصودًا).`;
  },
};
