import { LANGUAGE_LABELS } from './constants';
import type { Finding } from './types';
import { getContextLines } from './utils';
import { runValidationGate } from './validationGate';

/**
 * النموذج الافتراضي لـ Google Gemini.
 * ثابت واحد قابل للتغيير من صفحة الإعدادات داخل التطبيق دون تعديل الكود.
 */
export const DEFAULT_GEMINI_MODEL = 'gemini-2.0-flash';

export const SUGGESTED_GEMINI_MODELS: readonly string[] = [
  'gemini-2.5-flash',
  'gemini-2.5-pro',
  'gemini-2.0-flash',
  'gemini-2.0-flash-lite',
];

const SYSTEM_PROMPT = `أنت مدقق أمني خبير ومساعد تحسين الشرح والإصلاح في أداة CODSEC (الإصدار 0.1).
القواعد الصارمة:
1. اللغات المدعومة فقط: Python، JavaScript، C++، C.
2. مهمتك الوحيدة: تحسين الشرح العربي ومثال الإصلاح لنتيجة **مؤكدة** اكتشفها المحلل الثابت.
3. يُمنع اختراع ثغرات أو نتائج جديدة أو استخدام أمثلة من لغة تخالف لغة الملف.
4. التزم بالسطر المصاب والسياق المرفق فقط.
5. أخرج JSON صالحًا فقط بهذا الشكل:
{"explanation_ar":"...","fixInstructions_ar":"...","afterCode":"..."}

أمثلة مرجعية (Few-shot):
- Python: printo("hello" -> {"explanation_ar":"خطأ إملائي في print مع قوس مفتوح غير مغلق.","fixInstructions_ar":"صحّح الاسم إلى print وأغلق القوس.","afterCode":"print(\"hello\")"}
- Python: eval(user_input) -> {"explanation_ar":"استخدام eval على مدخل غير موثوق يسمح بتنفيذ كود.","fixInstructions_ar":"استبدل eval بـ ast.literal_eval للبيانات الحرفية.","afterCode":"ast.literal_eval(user_input)"}
- JavaScript: el.innerHTML = name -> {"explanation_ar":"إسناد قيمة غير منقاة إلى innerHTML يفتح ثغرة XSS.","fixInstructions_ar":"استخدم textContent للنصوص العادية.","afterCode":"el.textContent = name"}
- C: gets(buf); -> {"explanation_ar":"الدالة gets لا تتحقق من حجم الذاكرة وتسبب buffer overflow.","fixInstructions_ar":"استبدلها بـ fgets مع تحديد الحجم.","afterCode":"fgets(buf, sizeof(buf), stdin);"}
- C++: delete arr; // allocated with new[] -> {"explanation_ar":"تحرير مصفوفة محجوزة بـ new[] باستخدام delete يسبب سلوكًا غير معرّف.","fixInstructions_ar":"استخدم delete[] للمصفوفات أو std::vector.","afterCode":"delete[] arr;"}`;

/**
 * Redacts common secret / credential patterns before any snippet leaves the browser.
 */
export function redactSecrets(input: string): string {
  let out = input;
  // Private key blocks
  out = out.replace(
    /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)/g,
    '[REDACTED]'
  );
  // OpenAI / Stripe / generic sk- keys
  out = out.replace(/\bsk-[A-Za-z0-9_-]{8,}\b/g, '[REDACTED]');
  out = out.replace(/\bsk_live_[A-Za-z0-9_-]{8,}\b/g, '[REDACTED]');
  out = out.replace(/\bsk_test_[A-Za-z0-9_-]{8,}\b/g, '[REDACTED]');
  // AWS Access Key ID
  out = out.replace(/\bAKIA[0-9A-Z]{12,}\b/g, '[REDACTED]');
  // Google API key
  out = out.replace(/\bAIza[0-9A-Za-z_-]{20,}\b/g, '[REDACTED]');
  // GitHub tokens
  out = out.replace(/\bgh[pousr]_[A-Za-z0-9]{16,}\b/g, '[REDACTED]');
  // Hardcoded password/secret/token string assignments
  out = out.replace(
    /(\b(?:password|passwd|secret|secret_key|api_key|apiKey|access_token|accessToken|jwtSecret|private_key|privateKey)\s*[:=]\s*)(["'`])([^"'`]+)\2/gi,
    '$1$2[REDACTED]$2'
  );
  return out;
}

export interface AIRequestSpec {
  url: string;
  headers: Record<string, string>;
  body: string;
  redactedContext: string;
}

/**
 * Builds the Google Gemini API request using x-goog-api-key header (never query param)
 * and secret-redacted context lines.
 */
export function buildAIRequest(
  finding: Finding,
  fileContent: string,
  apiKey: string,
  model: string = DEFAULT_GEMINI_MODEL
): AIRequestSpec {
  const safeModel = encodeURIComponent((model || DEFAULT_GEMINI_MODEL).trim());
  const url = `https://generativelanguage.googleapis.com/v1beta/models/${safeModel}:generateContent`;

  const lines = fileContent.split('\n');
  const rawContext = getContextLines(lines, finding.line, 5);
  const redactedLine = redactSecrets(finding.codeLine);
  const redactedContext = redactSecrets(rawContext);
  const langLabel = LANGUAGE_LABELS[finding.language];

  const userPrompt = `اللغة: ${langLabel}
القاعدة المؤكدة: ${finding.ruleId} — ${finding.title_ar}
رقم السطر: ${finding.line}
السطر المصاب: ${redactedLine}
التصنيف: ${finding.kind === 'vulnerability' ? 'ثغرة أمنية' : 'خطأ برمجي'}
السياق (±5 أسطر):
${redactedContext}

حسّن الشرح والإصلاح بالعربية فقط وبنفس لغة الملف (${langLabel}) وأرجع JSON فقط.`;

  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    'x-goog-api-key': apiKey.trim(),
  };

  const body = JSON.stringify({
    system_instruction: { parts: [{ text: SYSTEM_PROMPT }] },
    contents: [{ role: 'user', parts: [{ text: userPrompt }] }],
    generationConfig: {
      temperature: 0.2,
      responseMimeType: 'application/json',
    },
  });

  return { url, headers, body, redactedContext };
}

export interface AIEnrichResult {
  finding: Finding;
  error_ar?: string;
}

export async function enrichFindingWithAI(
  finding: Finding,
  fileContent: string,
  apiKey: string,
  model: string = DEFAULT_GEMINI_MODEL
): Promise<AIEnrichResult> {
  if (!apiKey.trim()) {
    return {
      finding,
      error_ar: 'لم يتم إدخال مفتاح API في الإعدادات.',
    };
  }

  const lines = fileContent.split('\n');
  const { url, headers, body } = buildAIRequest(
    finding,
    fileContent,
    apiKey,
    model
  );

  try {
    const res = await fetch(url, {
      method: 'POST',
      headers,
      body,
    });

    if (res.status === 404) {
      return {
        finding,
        error_ar: `النموذج "${model || DEFAULT_GEMINI_MODEL}" غير متاح (خطأ 404). يمكنك تغيير اسم النموذج من صفحة الإعدادات.`,
      };
    }

    if (!res.ok) {
      return {
        finding,
        error_ar: `تعذر الاتصال بخدمة Google Gemini (رمز ${res.status}). تحقق من صحة المفتاح واسم النموذج.`,
      };
    }

    const data = await res.json();
    const rawText: string =
      data?.candidates?.[0]?.content?.parts?.[0]?.text ?? '';
    const parsed = JSON.parse(rawText);

    if (
      typeof parsed?.explanation_ar !== 'string' ||
      typeof parsed?.fixInstructions_ar !== 'string' ||
      typeof parsed?.afterCode !== 'string'
    ) {
      return {
        finding,
        error_ar: 'استجابة النموذج لم تطابق صيغة JSON المطلوبة وتم تجاهلها.',
      };
    }

    const candidate: Finding = {
      ...finding,
      explanation_ar: parsed.explanation_ar,
      fixInstructions_ar: parsed.fixInstructions_ar,
      afterCode: parsed.afterCode,
      aiEnhanced: true,
    };

    const { accepted, drops } = runValidationGate(
      [candidate],
      lines,
      finding.language
    );
    if (accepted.length === 0) {
      return {
        finding,
        error_ar: `رُفضت استجابة الذكاء الاصطناعي عبر بوابة التحقق: ${
          drops[0]?.reason ?? 'مخالفة لغة أو سياق'
        }`,
      };
    }

    return { finding: accepted[0] };
  } catch {
    return {
      finding,
      error_ar: 'حدث خطأ أثناء الاتصال بخدمة Google Gemini الاختيارية أو تحليل استجابتها.',
    };
  }
}
