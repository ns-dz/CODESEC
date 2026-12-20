import { AlertTriangle, Moon, Sun, Trash2 } from 'lucide-react';
import { DEFAULT_GEMINI_MODEL, SUGGESTED_GEMINI_MODELS } from '../engine/aiEnricher';
import { MAX_UPLOAD_BYTES } from '../engine/constants';
import type { LanguageSelection } from '../engine/types';
import type { AppSettings } from '../lib/storage';

interface SettingsViewProps {
  settings: AppSettings;
  onChange: (next: AppSettings) => void;
  onClearAllData: () => void;
  historyCount: number;
}

export function SettingsView({
  settings,
  onChange,
  onClearAllData,
  historyCount,
}: SettingsViewProps) {
  return (
    <div className="max-w-2xl space-y-8">
      <div className="border-b border-slate-200 dark:border-slate-800 pb-5">
        <h1 className="text-2xl font-bold text-slate-900 dark:text-slate-100">
          الإعدادات والخصوصية
        </h1>
        <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">
          لا يُرسل أي كود خارج جهازك إلا إذا فعّلت يدويًا تحسين الشرح بالذكاء الاصطناعي،
          وعندها تُرسل الأسطر المصابة مع ±5 أسطر سياق إلى خدمة Google Gemini.
        </p>
      </div>

      {/* Appearance & Language */}
      <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0f1623] p-6 space-y-5">
        <div className="flex items-center justify-between gap-4">
          <div>
            <h2 className="text-sm font-bold text-slate-900 dark:text-slate-100">
              المظهر
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              اختر بين الوضع الفاتح والوضع الداكن.
            </p>
          </div>
          <div className="inline-flex items-center p-1 rounded-lg bg-slate-100 dark:bg-slate-800">
            <button
              type="button"
              onClick={() => onChange({ ...settings, theme: 'light' })}
              className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-xs font-semibold cursor-pointer ${
                settings.theme === 'light'
                  ? 'bg-white text-slate-900'
                  : 'text-slate-500 dark:text-slate-400'
              }`}
            >
              <Sun className="w-3.5 h-3.5" aria-hidden="true" />
              فاتح
            </button>
            <button
              type="button"
              onClick={() => onChange({ ...settings, theme: 'dark' })}
              className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-xs font-semibold cursor-pointer ${
                settings.theme === 'dark'
                  ? 'bg-slate-900 text-slate-100'
                  : 'text-slate-500 dark:text-slate-400'
              }`}
            >
              <Moon className="w-3.5 h-3.5" aria-hidden="true" />
              داكن
            </button>
          </div>
        </div>

        <div className="border-t border-slate-100 dark:border-slate-800 pt-5 flex items-center justify-between gap-4">
          <div>
            <h2 className="text-sm font-bold text-slate-900 dark:text-slate-100">
              اللغة الافتراضية للفحص
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              الحد الأقصى لحجم الملفات المرفوعة: {(MAX_UPLOAD_BYTES / (1024 * 1024)).toFixed(0)} MB.
            </p>
          </div>
          <select
            value={settings.defaultLanguage}
            onChange={(e) =>
              onChange({
                ...settings,
                defaultLanguage: e.target.value as LanguageSelection,
              })
            }
            className="rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-xs text-slate-900 dark:text-slate-100"
            aria-label="اللغة الافتراضية للفحص"
          >
            <option value="auto">كشف تلقائي</option>
            <option value="python">Python</option>
            <option value="javascript">JavaScript</option>
            <option value="cpp">C++</option>
            <option value="c">C</option>
          </select>
        </div>
      </section>

      {/* Optional AI Enrichment */}
      <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0f1623] p-6 space-y-4">
        <div className="flex items-start justify-between gap-4">
          <div>
            <h2 className="text-sm font-bold text-slate-900 dark:text-slate-100">
              تحسين الشرح بالذكاء الاصطناعي (اختياري)
            </h2>
            <p className="mt-1 text-xs text-slate-500 dark:text-slate-400 leading-relaxed">
              يعمل CODSEC بالكامل دون هذا الخيار. لا يُرسل أي كود خارج جهازك إلا إذا فعّلت
              يدويًا تحسين الشرح بالذكاء الاصطناعي، وعندها تُرسل الأسطر المصابة مع ±5 أسطر
              سياق إلى خدمة Google Gemini (مع إخفاء الأنماط الشبيهة بالمفاتيح تلقائيًا).
            </p>
          </div>
          <input
            type="checkbox"
            checked={settings.aiEnabled}
            onChange={(e) => onChange({ ...settings, aiEnabled: e.target.checked })}
            className="mt-1 w-4 h-4 accent-orange-600 cursor-pointer"
            aria-label="تفعيل الذكاء الاصطناعي الاختياري"
          />
        </div>

        {settings.aiEnabled && (
          <div className="space-y-4 pt-3 border-t border-slate-100 dark:border-slate-800">
            <div className="rounded-lg border border-amber-300 dark:border-amber-800/70 bg-amber-50 dark:bg-amber-950/30 p-3.5 text-xs text-amber-900 dark:text-amber-200 flex items-start gap-2">
              <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" aria-hidden="true" />
              <p className="leading-relaxed">
                <strong>تحذير قبل الاستخدام:</strong> لا ترسل أكوادًا تحتوي على أسرار أو
                بيانات عملاء حساسة. يقوم التطبيق تلقائيًا باستبدال الأنماط الشبيهة
                بالمفاتيح (مثل <code>sk-</code> و<code>AKIA</code> و<code>-----BEGIN</code>
                وكلمات السر المكتوبة) بـ <code>[REDACTED]</code> قبل الإرسال، ولا يُحفظ
                المفتاح أبدًا داخل التقارير المصدّرة أو سجل IndexedDB.
              </p>
            </div>

            <div>
              <label
                htmlFor="codsec-ai-key"
                className="block text-xs font-semibold text-slate-700 dark:text-slate-300 mb-1"
              >
                مفتاح Google Gemini API (يُرسل عبر ترويسة x-goog-api-key فقط)
              </label>
              <input
                id="codsec-ai-key"
                type="password"
                dir="ltr"
                value={settings.aiApiKey}
                onChange={(e) => onChange({ ...settings, aiApiKey: e.target.value })}
                placeholder="AIza..."
                className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-xs font-mono text-slate-900 dark:text-slate-100"
              />
            </div>

            <div>
              <label
                htmlFor="codsec-ai-model"
                className="block text-xs font-semibold text-slate-700 dark:text-slate-300 mb-1"
              >
                اسم نموذج Gemini
              </label>
              <input
                id="codsec-ai-model"
                type="text"
                list="codsec-gemini-models"
                dir="ltr"
                value={settings.aiModel}
                onChange={(e) => onChange({ ...settings, aiModel: e.target.value })}
                placeholder={DEFAULT_GEMINI_MODEL}
                className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-xs font-mono text-slate-900 dark:text-slate-100"
              />
              <datalist id="codsec-gemini-models">
                {SUGGESTED_GEMINI_MODELS.map((m) => (
                  <option key={m} value={m} />
                ))}
              </datalist>
            </div>

            <label className="flex items-start gap-2 text-xs text-slate-600 dark:text-slate-300 cursor-pointer">
              <input
                type="checkbox"
                checked={settings.aiRememberKey}
                onChange={(e) =>
                  onChange({ ...settings, aiRememberKey: e.target.checked })
                }
                className="mt-0.5 accent-orange-600"
              />
              <span>
                <strong>تذكّر المفتاح على هذا الجهاز</strong> (افتراضيًا يُحفظ المفتاح في
                sessionStorage ويُمسح عند إغلاق التبويب. تفعيل هذا الخيار يحفظه في
                localStorage — لا تفعّله على أجهزة مشتركة.)
              </span>
            </label>

            <label className="flex items-start gap-2 text-xs text-slate-600 dark:text-slate-300 cursor-pointer">
              <input
                type="checkbox"
                checked={settings.aiConsentAccepted}
                onChange={(e) =>
                  onChange({ ...settings, aiConsentAccepted: e.target.checked })
                }
                className="mt-0.5 accent-orange-600"
              />
              <span>
                أوافق صراحةً على إرسال السطر المصاب والسياق المحيط (±5 أسطر بعد تنقية
                الأسرار) إلى خدمة Google Gemini فقط عند النقر على زر التحسين داخل التقرير.
              </span>
            </label>
          </div>
        )}
      </section>

      {/* Danger / Data Wipe */}
      <section className="rounded-xl border border-red-200 dark:border-red-900/50 bg-white dark:bg-[#0f1623] p-6 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h2 className="text-sm font-bold text-slate-900 dark:text-slate-100">
            مسح جميع البيانات المحلية
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            سيتم حذف سجل التحليلات ({historyCount} تقرير) وجميع الإعدادات والمفاتيح المحفوظة
            في sessionStorage وlocalStorage.
          </p>
        </div>
        <button
          type="button"
          onClick={onClearAllData}
          className="inline-flex items-center gap-1.5 rounded-lg bg-red-600 px-4 py-2 text-xs font-semibold text-white hover:bg-red-700 cursor-pointer whitespace-nowrap"
        >
          <Trash2 className="w-3.5 h-3.5" aria-hidden="true" />
          مسح كل البيانات
        </button>
      </section>
    </div>
  );
}
