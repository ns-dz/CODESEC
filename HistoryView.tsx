import { History, Trash2 } from 'lucide-react';
import { LANGUAGE_LABELS, RISK_TIER_COLORS } from '../engine/constants';
import type { ScanReport } from '../engine/types';

interface HistoryViewProps {
  reports: ScanReport[];
  onOpenReport: (report: ScanReport) => void;
  onDeleteReport: (id: string) => void;
  onClearAll: () => void;
  onGoToScan: () => void;
}

export function HistoryView({
  reports,
  onOpenReport,
  onDeleteReport,
  onClearAll,
  onGoToScan,
}: HistoryViewProps) {
  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-200 dark:border-slate-800 pb-5">
        <div>
          <h1 className="text-2xl font-bold text-slate-900 dark:text-slate-100">
            سجل التحليلات المحلية
          </h1>
          <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">
            يُحفظ السجل محليًا داخل متصفحك فقط عبر IndexedDB ولا يُرسل لأي خادم.
          </p>
        </div>
        {reports.length > 0 && (
          <button
            type="button"
            onClick={onClearAll}
            className="inline-flex items-center gap-1.5 rounded-lg border border-red-300 dark:border-red-800 px-3.5 py-2 text-xs font-semibold text-red-700 dark:text-red-300 hover:bg-red-50 dark:hover:bg-red-950/30 cursor-pointer"
          >
            <Trash2 className="w-3.5 h-3.5" aria-hidden="true" />
            مسح كل البيانات
          </button>
        )}
      </div>

      {reports.length === 0 ? (
        <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0f1623] p-12 text-center">
          <History className="w-8 h-8 text-slate-400 mx-auto mb-3" aria-hidden="true" />
          <h2 className="text-base font-bold text-slate-900 dark:text-slate-100">
            لا توجد تحليلات محفوظة بعد
          </h2>
          <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">
            ابدأ أول فحص ليتم حفظ التقرير محليًا وتتمكن من الرجوع إليه أو مقارنته لاحقًا.
          </p>
          <button
            type="button"
            onClick={onGoToScan}
            className="mt-4 rounded-lg bg-orange-600 px-4 py-2 text-xs font-semibold text-white hover:bg-orange-700 cursor-pointer"
          >
            ابدأ الفحص الآن
          </button>
        </div>
      ) : (
        <div className="divide-y divide-slate-200 dark:divide-slate-800 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0f1623] overflow-hidden">
          {reports.map((r) => (
            <div
              key={r.id}
              className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 px-5 py-4 hover:bg-slate-50 dark:hover:bg-slate-800/50 transition-colors"
            >
              <button
                type="button"
                onClick={() => onOpenReport(r)}
                className="text-right flex-1 min-w-0 cursor-pointer"
              >
                <div className="text-sm font-bold text-slate-900 dark:text-slate-100 truncate">
                  {r.name}
                </div>
                <div className="mt-1 text-xs text-slate-500 dark:text-slate-400 flex flex-wrap items-center gap-x-2">
                  <span>{new Date(r.createdAt).toLocaleString('ar-SA')}</span>
                  <span aria-hidden="true">·</span>
                  <span>
                    {r.languagesDetected.map((l) => LANGUAGE_LABELS[l]).join('، ') || 'غير محددة'}
                  </span>
                  <span aria-hidden="true">·</span>
                  <span className="tabular-nums">{r.risk.vulnerabilityCount} ثغرة</span>
                  <span aria-hidden="true">·</span>
                  <span className="tabular-nums">{r.risk.bugCount} خطأ برمجي</span>
                </div>
              </button>

              <div className="flex items-center gap-3 shrink-0">
                <span
                  className="text-sm font-bold tabular-nums"
                  style={{ color: RISK_TIER_COLORS[r.risk.tier] }}
                >
                  {r.risk.overallScore}% ({r.risk.tierLabel_ar})
                </span>
                <button
                  type="button"
                  onClick={() => onDeleteReport(r.id)}
                  className="p-2 rounded-lg text-slate-400 hover:text-red-600 hover:bg-red-50 dark:hover:bg-red-950/30 cursor-pointer"
                  aria-label={`حذف التقرير ${r.name}`}
                >
                  <Trash2 className="w-4 h-4" aria-hidden="true" />
                </button>
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
