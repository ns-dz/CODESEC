import { CODSEC_VERSION, type SupportedLanguage } from '../engine/types';
import { LANGUAGE_LABELS_AR } from '../engine/constants';
import { ALL_RULES } from '../engine/rules';

const SUPPORTED: SupportedLanguage[] = ['python', 'javascript', 'c', 'cpp'];

export function AboutView() {
  return (
    <div className="max-w-3xl space-y-8">
      <div className="flex items-center gap-4 border-b border-slate-200 dark:border-slate-800 pb-6">
        <img
          src="/assets/aistudio/Orange_Minimalist_Fingerprint_Logo_23084cd1.png"
          alt="شعار CODSEC"
          className="w-14 h-14 object-contain dark:invert"
        />
        <div>
          <h1 className="text-2xl font-bold text-slate-900 dark:text-slate-100">
            عن CODSEC — الإصدار {CODSEC_VERSION}
          </h1>
          <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">
            محلل ساكن عربي محلي لكشف الثغرات الأمنية والأخطاء البرمجية بدقة عالية.
          </p>
        </div>
      </div>

      <section className="space-y-2.5 text-sm text-slate-700 dark:text-slate-300 leading-relaxed">
        <h2 className="text-base font-bold text-slate-900 dark:text-slate-100">
          نطاق الإصدار {CODSEC_VERSION}
        </h2>
        <p>
          يركّز الإصدار {CODSEC_VERSION} على أربع لغات فقط لتحقيق دقة عالية وتجنّب النتائج
          المضلّلة. أي ملف بلغة أخرى يُرفض برسالة واضحة دون انهيار ودون تطبيق قواعد غريبة:
        </p>
        <ul className="list-disc pr-5 space-y-1">
          {SUPPORTED.map((lang) => (
            <li key={lang}>{LANGUAGE_LABELS_AR[lang]}</li>
          ))}
        </ul>
      </section>

      <section className="space-y-2.5 text-sm text-slate-700 dark:text-slate-300 leading-relaxed">
        <h2 className="text-base font-bold text-slate-900 dark:text-slate-100">
          كيف يعمل المحرك داخليًا؟
        </h2>
        <ol className="list-decimal pr-5 space-y-2">
          <li>
            <strong>كشف اللغة الصارم:</strong> من امتداد الملف أولًا ثم تحليل المحتوى، مع
            إمكانية الاختيار اليدوي وإعادة الفحص فورًا.
          </li>
          <li>
            <strong>محللات حقيقية داخل Web Worker:</strong> محلل Acorn AST لـ JavaScript،
            ومحلل تقطيع وهيكلة وتتبّع إزاحة لـ Python، ومحلل هيكلي لـ C وC++ دون تنفيذ
            الكود المفحوص أبدًا.
          </li>
          <li>
            <strong>قواعد مفصولة لكل لغة ({ALL_RULES.length} قاعدة فعالة):</strong> كل قاعدة
            تحمل حقل <code>languages</code> ودوال <code>explain</code> و<code>fix</code>{' '}
            تولّد النص والإصلاح من السطر الفعلي.
          </li>
          <li>
            <strong>بوابة التحقق (Validation Gate):</strong> تتأكد برمجيًا أن السطر
            المقتبس موجود فعلًا، وأن لغة الإصلاح تطابق لغة الملف، وتحذف أي قوالب دخيلة أو
            حقول استغلال عن الأخطاء البرمجية العادية.
          </li>
          <li>
            <strong>فصل الأخطاء عن الثغرات:</strong> أخطاء الصياغة والأسماء (مثل{' '}
            <code>printo</code> → <code>print</code>) لا تأخذ سيناريو استغلال ولا ترفع
            نسبة الخطورة الإجمالية بوزن الثغرات.
          </li>
        </ol>
      </section>

      <section className="space-y-2.5 text-sm text-slate-700 dark:text-slate-300 leading-relaxed">
        <h2 className="text-base font-bold text-slate-900 dark:text-slate-100">
          الخصوصية والأمان
        </h2>
        <p>
          لا يُرسل أي كود خارج جهازك إلا إذا فعّلت يدويًا تحسين الشرح بالذكاء الاصطناعي،
          وعندها تُرسل الأسطر المصابة مع ±5 أسطر سياق إلى خدمة Google Gemini (مع إخفاء
          الأنماط الشبيهة بالمفاتيح تلقائيًا). لا حسابات، لا تسجيل دخول، لا تتبّع خارجي،
          ويُحفظ مفتاح API في <code>sessionStorage</code> افتراضيًا ولا يُحفظ أبدًا داخل
          التقارير أو IndexedDB.
        </p>
      </section>

      <section className="space-y-2.5 text-sm text-slate-700 dark:text-slate-300 leading-relaxed">
        <h2 className="text-base font-bold text-slate-900 dark:text-slate-100">
          إضافة قاعدة جديدة أو حدود الإصدار {CODSEC_VERSION}
        </h2>
        <p>
          لإضافة قاعدة جديدة، أضف كائنًا يطبق واجهة <code>RuleDefinition</code> داخل ملف
          اللغة المناسب في <code>src/engine/rules/</code> وأدرجها في <code>index.ts</code>،
          ثم أضف عينتها المصابة والسليمة في <code>src/corpus/labeledCorpus.ts</code> وشغّل{' '}
          <code>npm run eval</code>.
        </p>
        <p className="text-xs text-slate-500 dark:text-slate-400">
          حدود معروفة في الإصدار {CODSEC_VERSION}: المحللات المحلية لـ Python وC/C++ تعمل
          دون إنترنت بالكامل لتجنّب تحميل حزم ضخمة من شبكات CDN؛ لذا قد تتأثر دقة تتبع
          البيانات المعقد عبر ملفات متعددة.
        </p>
      </section>
    </div>
  );
}
