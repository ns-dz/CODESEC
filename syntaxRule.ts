import { LANGUAGE_LABELS } from '../constants';
import type { RuleDefinition } from '../types';

export const syntaxErrorRule: RuleDefinition = {
  id: 'core/syntax-error',
  title_ar: 'خطأ في صياغة اللغة (SyntaxError)',
  category: 'syntax',
  kind: 'bug',
  languages: ['python', 'javascript', 'c', 'cpp'],
  defaultSeverity: 'low',
  defaultScore: 20,
  detect(ctx) {
    return ctx.parsed.syntaxIssues.map((issue) => {
      const codeLine = ctx.parsed.lines[issue.line - 1] ?? issue.codeLine;
      const afterCode = issue.suggestedAfter ?? codeLine;
      const score =
        issue.subType === 'indentation' || issue.subType === 'tab_error'
          ? 22
          : issue.subType === 'unclosed_paren' ||
            issue.subType === 'unclosed_bracket' ||
            issue.subType === 'unclosed_brace' ||
            issue.subType === 'unclosed_quote'
          ? 18
          : 15;
      return {
        line: issue.line,
        column: issue.column,
        codeLine,
        symbol: issue.expectedChar,
        detail: issue.message_ar,
        beforeCode: codeLine,
        afterCode,
        severityScore: score,
        severity: 'low',
        confidence: 'high',
        impact_ar: 'توقف التشغيل',
        meta: { subType: issue.subType },
      };
    });
  },
  explain(match, ctx) {
    const langLabel = LANGUAGE_LABELS[ctx.language];
    return `خطأ صياغة في لغة ${langLabel} عند السطر ${match.line}: ${
      match.detail ?? 'تركيب السطر غير مكتمل أو غير صحيح.'
    } يؤدي هذا الخطأ إلى توقف التشغيل أو فشل ترجمة الكود، وليس ثغرة أمنية.`;
  },
  fix(match, ctx) {
    const langLabel = LANGUAGE_LABELS[ctx.language];
    const subType = match.meta?.subType;
    if (subType === 'unclosed_paren') {
      return `أغلق القوس الدائري ')' في نهاية العبارة في لغة ${langLabel} ليصبح السطر صحيحًا تركيبيًا.`;
    }
    if (subType === 'unclosed_brace') {
      return `أغلق القوس المعقوف '}' المطابق للكتلة المفتوحة في لغة ${langLabel}.`;
    }
    if (subType === 'unclosed_bracket') {
      return `أغلق القوس المربع ']' في السطر المذكور بلغة ${langLabel}.`;
    }
    if (subType === 'unclosed_quote') {
      return `أغلق علامة الاقتباس المفتوحة (${match.symbol ?? '"'}) في لغة ${langLabel}.`;
    }
    if (subType === 'missing_colon') {
      return `أضف النقطتين ':' في نهاية رأس الجملة وفق قواعد ${langLabel}.`;
    }
    if (subType === 'missing_semicolon') {
      return `أضف الفاصلة المنقوطة ';' في نهاية العبارة وفق قواعد ${langLabel}.`;
    }
    if (subType === 'tab_error' || subType === 'indentation') {
      return `وحّد المسافات البادئة (4 مسافات لكل مستوى) وتجنّب خلط Tabs مع Spaces في ${langLabel}.`;
    }
    return `صحّح التركيب النحوي للسطر ${match.line} وفق قواعد ${langLabel}.`;
  },
};
