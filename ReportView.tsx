import {
  AlertTriangle,
  ArrowUpLeft,
  Check,
  Copy,
  Download,
  FileCode2,
  GitCompare,
  Printer,
  Search,
  Sparkles,
} from 'lucide-react';
import { useMemo, useState } from 'react';
import {
  Bar,
  BarChart,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { enrichFindingWithAI } from '../engine/aiEnricher';
import {
  CATEGORY_LABELS_AR,
  CONFIDENCE_LABELS_AR,
  LANGUAGE_LABELS,
  SEVERITY_LABELS_AR,
} from '../engine/constants';
import type {
  Finding,
  FindingCategory,
  FindingKind,
  ScanReport,
  SeverityLevel,
} from '../engine/types';
import {
  exportReportAsHtml,
  exportReportAsJson,
  exportReportAsPrintablePdf,
} from '../lib/exporters';
import type { AppSettings } from '../lib/storage';
import { RiskGauge } from './RiskGauge';

interface ReportViewProps {
  report: ScanReport;
  history: ScanReport[];
  settings: AppSettings;
  onUpdateReport: (updated: ScanReport) => void;
  onJumpToLine: (fileName: string, line: number) => void;
  onGoToScan: () => void;
}

const SEVERITY_COLORS: Record<SeverityLevel, string> = {
  critical: '#dc2626',
  high: '#ea580c',
  medium: '#d97706',
  low: '#2563eb',
  info: '#64748b',
};

function findingSignature(f: Finding): string {
  return `${f.fileName}:${f.ruleId}:${f.codeLine.trim()}`;
}

export function ReportView({
  report,
  history,
  settings,
  onUpdateReport,
  onJumpToLine,
  onGoToScan,
}: ReportViewProps) {
  const [search, setSearch] = useState('');
  const [kindFilter, setKindFilter] = useState<'all' | FindingKind>('all');
  const [severityFilter, setSeverityFilter] = useState<'all' | SeverityLevel>('all');
  const [categoryFilter, setCategoryFilter] = useState<'all' | FindingCategory>('all');
  const [selectedId, setSelectedId] = useState<string | null>(
    report.findings[0]?.id ?? null
  );
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [compareId, setCompareId] = useState<string>('');
  const [aiLoadingId, setAiLoadingId] = useState<string | null>(null);
  const [aiMessage, setAiMessage] = useState<string | null>(null);

  const otherReports = history.filter((r) => r.id !== report.id);
  const compareTarget = otherReports.find((r) => r.id === compareId) ?? null;

  const diffSummary = useMemo(() => {
    if (!compareTarget) return null;
    const prevSet = new Set(compareTarget.findings.map(findingSignature));
    const currSet = new Set(report.findings.map(findingSignature));
    return {
      fixed: compareTarget.findings.filter((f) => !currSet.has(findingSignature(f))),
      added: report.findings.filter((f) => !prevSet.has(findingSignature(f))),
      remaining: report.findings.filter((f) => prevSet.has(findingSignature(f))),
    };
  }, [compareTarget, report.findings]);

  const filteredFindings = useMemo(() => {
    const q = search.trim().toLowerCase();
    return report.findings.filter((f) => {
      if (kindFilter !== 'all' && f.kind !== kindFilter) return false;
      if (severityFilter !== 'all' && f.severity !== severityFilter) return false;
      if (categoryFilter !== 'all' && f.category !== categoryFilter) return false;
      if (q) {
        const hay = `${f.title_ar} ${f.fileName} ${f.codeLine} ${f.cwe ?? ''} ${f.explanation_ar}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [report.findings, search, kindFilter, severityFilter, categoryFilter]);

  const activeFinding =
    filteredFindings.find((f) => f.id === selectedId) ?? filteredFindings[0] ?? null;

  const severityChartData = useMemo(
    () =>
      (['critical', 'high', 'medium', 'low', 'info'] as SeverityLevel[])
        .map((s) => ({
          name: SEVERITY_LABELS_AR[s],
          value: report.countsBySeverity[s],
          color: SEVERITY_COLORS[s],
        }))
        .filter((d) => d.value > 0),
    [report.countsBySeverity]
  );

  const categoryChartData = useMemo(
    () =>
      (['security', 'syntax', 'logic', 'resource', 'performance', 'quality'] as FindingCategory[])
        .map((c) => ({
          name: CATEGORY_LABELS_AR[c],
          count: report.countsByCategory[c],
        }))
        .filter((d) => d.count > 0),
    [report.countsByCategory]
  );

  const handleCopy = async (id: string, text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedId(id);
      setTimeout(() => setCopiedId(null), 1500);
    } catch {
      // ignore
    }
  };

  const handleStatusChange = (id: string, status: Finding['status']) => {
    const next: ScanReport = {
      ...report,
      findings: report.findings.map((f) => (f.id === id ? { ...f, status } : f)),
    };
    onUpdateReport(next);
  };

  const handleAIEnrich = async (finding: Finding) => {
    setAiMessage(null);
    setAiLoadingId(finding.id);
    const src = report.sources.find((s) => s.fileId === finding.fileId);
    const res = await enrichFindingWithAI(
      finding,
      src?.content ?? finding.codeLine,
      settings.aiApiKey,
      settings.aiModel
    );
    setAiLoadingId(null);
    if (res.error_ar) {
      setAiMessage(res.error_ar);
      return;
    }
    const updated: ScanReport = {
      ...report,
      findings: report.findings.map((f) => (f.id === finding.id ? res.finding : f)),
    };
    onUpdateReport(updated);
    setAiMessage('تم تحسين الشرح والإصلاح بنجاح واجتياز بوابة التحقق.');
  };

  const canUseAI =
    settings.aiEnabled && settings.aiConsentAccepted && settings.aiApiKey.trim().length > 0;

  return (
    <div className="space-y-6">
      {/* Header Bar */}
      <div className="flex flex-col md:flex-row md:items-start md:justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-slate-900 dark:text-slate-100">
            {report.name}
          </h1>
          <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
            الإصدار {report.version}
            <span className="mx-2" aria-hidden="true">·</span>
            {new Date(report.createdAt).toLocaleString('ar-SA')}
            <span className="mx-2" aria-hidden="true">·</span>
            <span className="tabular-nums">{report.totalFiles}</span> ملف
            <span className="mx-2" aria-hidden="true">·</span>
            <span className="tabular-nums">{report.totalLines}</span> سطر
            <span className="mx-2" aria-hidden="true">·</span>
            <span className="tabular-nums">{report.durationMs}ms</span>
            {report.languagesDetected.length > 0 && (
              <>
                <span className="mx-2" aria-hidden="true">·</span>
                {report.languagesDetected.map((l) => LANGUAGE_LABELS[l]).join('، ')}
              </>
            )}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 no-print">
          <button
            type="button"
            onClick={() => exportReportAsPrintablePdf(report)}
            className="inline-flex items-center gap-1.5 rounded-lg bg-slate-900 dark:bg-slate-100 px-3.5 py-2 text-xs font-semibold text-white dark:text-slate-900 hover:opacity-90 cursor-pointer whitespace-nowrap"
          >
            <Printer className="w-3.5 h-3.5" aria-hidden="true" />
            PDF / طباعة
          </button>
          <button
            type="button"
            onClick={() => exportReportAsHtml(report)}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0f1623] px-3.5 py-2 text-xs font-semibold text-slate-800 dark:text-slate-100 hover:bg-slate-50 dark:hover:bg-slate-800 cursor-pointer whitespace-nowrap"
          >
            <Download className="w-3.5 h-3.5" aria-hidden="true" />
            HTML
          </button>
          <button
            type="button"
            onClick={() => exportReportAsJson(report)}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0f1623] px-3.5 py-2 text-xs font-semibold text-slate-800 dark:text-slate-100 hover:bg-slate-50 dark:hover:bg-slate-800 cursor-pointer whitespace-nowrap"
          >
            <Download className="w-3.5 h-3.5" aria-hidden="true" />
            JSON
          </button>
        </div>
      </div>

      {/* Skipped / Unsupported files warning */}
      {report.unsupportedFiles.length > 0 && (
        <div className="rounded-xl border border-amber-300 dark:border-amber-800/70 bg-amber-50 dark:bg-amber-950/30 p-4 text-xs text-amber-900 dark:text-amber-200 flex items-start gap-2.5">
          <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" aria-hidden="true" />
          <div className="space-y-1">
            {report.unsupportedFiles.map((u) => (
              <div key={u.fileName}>
                <strong className="font-mono">{u.fileName}</strong>: {u.message_ar}
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Executive Summary Bento */}
      <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0f1623] p-6">
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-center">
          <div className="lg:col-span-3 flex flex-col items-center">
            <RiskGauge risk={report.risk} />
          </div>

          <div className="lg:col-span-9 space-y-5">
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-4">
              <div className="border-r border-slate-100 dark:border-slate-800 pr-4 first:border-r-0 first:pr-0">
                <div className="text-xs text-slate-500 dark:text-slate-400">الثغرات الأمنية</div>
                <div className="mt-1 text-2xl font-bold text-red-600 dark:text-red-400 tabular-nums">
                  {report.risk.vulnerabilityCount}
                </div>
              </div>
              <div className="border-r border-slate-100 dark:border-slate-800 pr-4">
                <div className="text-xs text-slate-500 dark:text-slate-400">الأخطاء البرمجية</div>
                <div className="mt-1 text-2xl font-bold text-blue-600 dark:text-blue-400 tabular-nums">
                  {report.risk.bugCount}
                </div>
              </div>
              <div className="border-r border-slate-100 dark:border-slate-800 pr-4">
                <div className="text-xs text-slate-500 dark:text-slate-400">أخطاء الصياغة</div>
                <div className="mt-1 text-2xl font-bold text-amber-600 dark:text-amber-400 tabular-nums">
                  {report.risk.syntaxErrorCount}
                </div>
              </div>
              <div className="border-r border-slate-100 dark:border-slate-800 pr-4">
                <div className="text-xs text-slate-500 dark:text-slate-400">الملفات المفحوصة</div>
                <div className="mt-1 text-2xl font-bold text-slate-900 dark:text-slate-100 tabular-nums">
                  {report.fileSummaries.filter((f) => f.language !== null).length}
                </div>
              </div>
            </div>

            <div className="pt-4 border-t border-slate-100 dark:border-slate-800 text-xs text-slate-600 dark:text-slate-400 leading-relaxed space-y-1">
              <p>{report.risk.formula_ar}</p>
              <p className="text-slate-500 dark:text-slate-500">{report.risk.disclaimer_ar}</p>
            </div>
          </div>
        </div>
      </section>

      {/* Master-Detail Findings Explorer */}
      {report.findings.length === 0 ? (
        <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0f1623] p-12 text-center">
          <FileCode2 className="w-9 h-9 text-emerald-600 mx-auto mb-3" aria-hidden="true" />
          <h3 className="text-base font-bold text-slate-900 dark:text-slate-100">
            لم تُكتشف مشكلات ضمن قواعد الإصدار 0.1
          </h3>
          <p className="mt-1.5 text-sm text-slate-500 dark:text-slate-400">
            الكود المفحوص نظيف وفق القواعد المحلية الحالية، وتبقى المراجعة البشرية موصى بها.
          </p>
          <button
            type="button"
            onClick={onGoToScan}
            className="mt-5 rounded-lg bg-orange-600 px-5 py-2.5 text-xs font-bold text-white hover:bg-orange-700 cursor-pointer"
          >
            فحص كود آخر
          </button>
        </div>
      ) : (
        <section className="space-y-4">
          {/* Filters Toolbar */}
          <div className="flex flex-wrap items-center justify-between gap-3 no-print">
            <div className="inline-flex items-center p-1 rounded-lg bg-white dark:bg-[#0f1623] border border-slate-200 dark:border-slate-800">
              {(
                [
                  ['all', `الكل (${report.findings.length})`],
                  ['vulnerability', `ثغرات (${report.risk.vulnerabilityCount})`],
                  ['bug', `أخطاء (${report.risk.bugCount})`],
                ] as const
              ).map(([val, label]) => (
                <button
                  key={val}
                  type="button"
                  onClick={() => setKindFilter(val)}
                  className={`px-3 py-1.5 rounded-md text-xs font-semibold transition-colors cursor-pointer whitespace-nowrap ${
                    kindFilter === val
                      ? 'bg-slate-900 text-white dark:bg-slate-100 dark:text-slate-900'
                      : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
                  }`}
                >
                  {label}
                </button>
              ))}
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <select
                value={severityFilter}
                onChange={(e) => setSeverityFilter(e.target.value as 'all' | SeverityLevel)}
                className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0f1623] px-3 py-1.5 text-xs text-slate-800 dark:text-slate-100"
                aria-label="تصفية حسب الخطورة"
              >
                <option value="all">كل المستويات</option>
                <option value="critical">حرجة</option>
                <option value="high">عالية</option>
                <option value="medium">متوسطة</option>
                <option value="low">منخفضة</option>
                <option value="info">معلوماتية</option>
              </select>

              <select
                value={categoryFilter}
                onChange={(e) => setCategoryFilter(e.target.value as 'all' | FindingCategory)}
                className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0f1623] px-3 py-1.5 text-xs text-slate-800 dark:text-slate-100"
                aria-label="تصفية حسب الفئة"
              >
                <option value="all">كل الفئات</option>
                <option value="security">أمان</option>
                <option value="syntax">صياغة</option>
                <option value="logic">منطق وأسماء</option>
                <option value="resource">موارد وذاكرة</option>
                <option value="quality">جودة الكود</option>
              </select>

              <div className="relative">
                <Search
                  className="w-3.5 h-3.5 absolute right-2.5 top-1/2 -translate-y-1/2 text-slate-400"
                  aria-hidden="true"
                />
                <input
                  type="search"
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                  placeholder="بحث..."
                  className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0f1623] pr-8 pl-3 py-1.5 text-xs text-slate-800 dark:text-slate-100 w-40"
                  aria-label="بحث في النتائج"
                />
              </div>
            </div>
          </div>

          {aiMessage && (
            <div className="rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-[#0f1623] px-4 py-2.5 text-xs text-slate-700 dark:text-slate-200">
              {aiMessage}
            </div>
          )}

          {/* Split Explorer */}
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-start">
            {/* Master List */}
            <div className="lg:col-span-5 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0f1623] overflow-hidden max-h-[600px] overflow-y-auto divide-y divide-slate-100 dark:divide-slate-800">
              {filteredFindings.length === 0 ? (
                <div className="p-8 text-center text-xs text-slate-500 dark:text-slate-400">
                  لا توجد نتائج مطابقة للتصفية الحالية.
                </div>
              ) : (
                filteredFindings.map((f, idx) => {
                  const isActive = activeFinding?.id === f.id;
                  return (
                    <button
                      key={f.id}
                      type="button"
                      onClick={() => setSelectedId(f.id)}
                      className={`w-full text-right px-4 py-3.5 transition-colors cursor-pointer ${
                        isActive
                          ? 'bg-orange-50/80 dark:bg-orange-950/30'
                          : 'hover:bg-slate-50 dark:hover:bg-slate-800/40'
                      }`}
                    >
                      <div className="text-sm font-bold text-slate-900 dark:text-slate-100 leading-snug">
                        {idx + 1}. {f.title_ar}
                      </div>
                      <div className="mt-1 flex flex-wrap items-center gap-x-2 text-xs text-slate-500 dark:text-slate-400">
                        <span
                          className="font-semibold tabular-nums"
                          style={{ color: SEVERITY_COLORS[f.severity] }}
                        >
                          {SEVERITY_LABELS_AR[f.severity]} · {f.score}
                        </span>
                        <span aria-hidden="true">·</span>
                        <span className="font-mono truncate max-w-[140px]">
                          {f.fileName}:{f.line}
                        </span>
                        {f.kind === 'vulnerability' && f.cwe && (
                          <>
                            <span aria-hidden="true">·</span>
                            <span className="font-mono">{f.cwe}</span>
                          </>
                        )}
                      </div>
                    </button>
                  );
                })
              )}
            </div>

            {/* Detail Pane */}
            <div className="lg:col-span-7 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0f1623] p-6">
              {activeFinding ? (
                <div className="space-y-5 text-sm">
                  <div className="flex flex-wrap items-start justify-between gap-3 border-b border-slate-100 dark:border-slate-800 pb-4">
                    <div>
                      <div className="text-xs text-slate-500 dark:text-slate-400 mb-1">
                        {activeFinding.kind === 'vulnerability' ? 'ثغرة أمنية' : 'خطأ برمجي'}
                        <span className="mx-1.5" aria-hidden="true">·</span>
                        {CATEGORY_LABELS_AR[activeFinding.category]}
                        <span className="mx-1.5" aria-hidden="true">·</span>
                        {LANGUAGE_LABELS[activeFinding.language]}
                        {activeFinding.limitedAccuracy && (
                          <>
                            <span className="mx-1.5" aria-hidden="true">·</span>
                            <span className="text-amber-600 dark:text-amber-400">دقة محدودة</span>
                          </>
                        )}
                      </div>
                      <h2 className="text-lg font-bold text-slate-900 dark:text-slate-100">
                        {activeFinding.title_ar}
                      </h2>
                    </div>

                    <span
                      className="text-sm font-bold tabular-nums whitespace-nowrap"
                      style={{ color: SEVERITY_COLORS[activeFinding.severity] }}
                    >
                      {SEVERITY_LABELS_AR[activeFinding.severity]} ({activeFinding.score}/100)
                    </span>
                  </div>

                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                    <div>
                      <div className="text-xs font-bold text-slate-500 dark:text-slate-400 mb-1">
                        الوصف
                      </div>
                      <p className="text-slate-700 dark:text-slate-300 leading-relaxed">
                        {activeFinding.explanation_ar}
                      </p>
                    </div>
                    <div>
                      <div className="text-xs font-bold text-slate-500 dark:text-slate-400 mb-1">
                        الأثر والثقة
                      </div>
                      <p className="text-slate-700 dark:text-slate-300 leading-relaxed">
                        {activeFinding.impact_ar}
                      </p>
                      <p className="mt-1.5 text-xs text-slate-500 dark:text-slate-400">
                        درجة الثقة: <strong>{CONFIDENCE_LABELS_AR[activeFinding.confidence]}</strong>
                        <span className="mx-2" aria-hidden="true">·</span>
                        <span className="font-mono">{activeFinding.fileName}:{activeFinding.line}</span>
                      </p>
                    </div>
                  </div>

                  {/* Security-ONLY metadata */}
                  {activeFinding.kind === 'vulnerability' &&
                    (activeFinding.exploitScenario_ar || activeFinding.cwe) && (
                      <div className="rounded-lg border border-red-200 dark:border-red-900/50 bg-red-50/70 dark:bg-red-950/20 p-4 text-xs text-red-900 dark:text-red-200 space-y-1.5">
                        {activeFinding.exploitScenario_ar && (
                          <p>
                            <strong>سيناريو استغلال مبسط:</strong>{' '}
                            {activeFinding.exploitScenario_ar}
                          </p>
                        )}
                        <div className="flex flex-wrap gap-x-4 text-red-800 dark:text-red-300">
                          {activeFinding.cwe && <span className="font-mono">{activeFinding.cwe}</span>}
                          {activeFinding.owasp && <span>{activeFinding.owasp}</span>}
                          {activeFinding.exploitability && (
                            <span>
                              سهولة الاستغلال:{' '}
                              {activeFinding.exploitability === 'high'
                                ? 'عالية'
                                : activeFinding.exploitability === 'medium'
                                ? 'متوسطة'
                                : 'منخفضة'}
                            </span>
                          )}
                        </div>
                      </div>
                    )}

                  <div>
                    <div className="text-xs font-bold text-slate-500 dark:text-slate-400 mb-1">
                      طريقة الإصلاح ({LANGUAGE_LABELS[activeFinding.fixLanguage]})
                    </div>
                    <p className="text-slate-700 dark:text-slate-300 leading-relaxed">
                      {activeFinding.fixInstructions_ar}
                    </p>
                  </div>

                  <div className="space-y-3">
                    <div>
                      <div className="text-xs font-semibold text-slate-500 dark:text-slate-400 mb-1">
                        قبل الإصلاح
                      </div>
                      <pre
                        dir="ltr"
                        className="rounded-lg bg-slate-900 text-slate-100 p-3.5 text-xs overflow-x-auto leading-relaxed"
                      >
                        <code>{activeFinding.beforeCode}</code>
                      </pre>
                    </div>
                    <div>
                      <div className="flex items-center justify-between mb-1">
                        <span className="text-xs font-semibold text-emerald-700 dark:text-emerald-400">
                          بعد الإصلاح ({LANGUAGE_LABELS[activeFinding.fixLanguage]})
                        </span>
                        <button
                          type="button"
                          onClick={() => handleCopy(activeFinding.id, activeFinding.afterCode)}
                          className="inline-flex items-center gap-1 text-xs text-slate-500 hover:text-orange-600 cursor-pointer no-print"
                        >
                          {copiedId === activeFinding.id ? (
                            <>
                              <Check className="w-3 h-3" aria-hidden="true" />
                              تم النسخ
                            </>
                          ) : (
                            <>
                              <Copy className="w-3 h-3" aria-hidden="true" />
                              نسخ الإصلاح
                            </>
                          )}
                        </button>
                      </div>
                      <pre
                        dir="ltr"
                        className="rounded-lg bg-slate-900 text-emerald-200 p-3.5 text-xs overflow-x-auto leading-relaxed"
                      >
                        <code>{activeFinding.afterCode}</code>
                      </pre>
                    </div>
                  </div>

                  <div className="flex flex-wrap items-center justify-between gap-2 pt-3 border-t border-slate-100 dark:border-slate-800 no-print">
                    <div className="flex flex-wrap items-center gap-2">
                      <button
                        type="button"
                        onClick={() => onJumpToLine(activeFinding.fileName, activeFinding.line)}
                        className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 dark:border-slate-700 px-3 py-1.5 text-xs font-semibold text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 cursor-pointer"
                      >
                        <ArrowUpLeft className="w-3.5 h-3.5" aria-hidden="true" />
                        فتح في المحرر (سطر {activeFinding.line})
                      </button>

                      {canUseAI && (
                        <button
                          type="button"
                          onClick={() => handleAIEnrich(activeFinding)}
                          disabled={aiLoadingId === activeFinding.id}
                          className="inline-flex items-center gap-1.5 rounded-lg border border-orange-300 dark:border-orange-800 px-3 py-1.5 text-xs font-semibold text-orange-700 dark:text-orange-300 hover:bg-orange-50 dark:hover:bg-orange-950/30 cursor-pointer disabled:opacity-50"
                        >
                          <Sparkles className="w-3.5 h-3.5" aria-hidden="true" />
                          {aiLoadingId === activeFinding.id
                            ? 'جارٍ التحسين...'
                            : 'تحسين بالذكاء الاصطناعي'}
                        </button>
                      )}
                    </div>

                    <select
                      value={activeFinding.status}
                      onChange={(e) =>
                        handleStatusChange(activeFinding.id, e.target.value as Finding['status'])
                      }
                      className="rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-2.5 py-1.5 text-xs text-slate-700 dark:text-slate-200"
                      aria-label="تحديث حالة النتيجة"
                    >
                      <option value="open">مفتوحة</option>
                      <option value="fixed">تم الإصلاح</option>
                      <option value="ignored">متجاهَلة</option>
                    </select>
                  </div>
                </div>
              ) : (
                <div className="py-12 text-center text-xs text-slate-500 dark:text-slate-400">
                  اختر نتيجة من القائمة لعرض تفاصيلها الكاملة.
                </div>
              )}
            </div>
          </div>
        </section>
      )}

      {/* Charts */}
      {report.findings.length > 0 && (
        <section className="grid grid-cols-1 md:grid-cols-2 gap-5">
          <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0f1623] p-5">
            <h3 className="text-sm font-bold text-slate-900 dark:text-slate-100 mb-3">
              توزيع الخطورة
            </h3>
            <div className="h-52 w-full" dir="ltr">
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie
                    data={severityChartData}
                    dataKey="value"
                    nameKey="name"
                    cx="50%"
                    cy="50%"
                    innerRadius={44}
                    outerRadius={74}
                    paddingAngle={2}
                  >
                    {severityChartData.map((entry, idx) => (
                      <Cell key={idx} fill={entry.color} />
                    ))}
                  </Pie>
                  <Tooltip />
                </PieChart>
              </ResponsiveContainer>
            </div>
            <div className="mt-2 flex flex-wrap justify-center gap-x-4 gap-y-1 text-xs text-slate-600 dark:text-slate-300">
              {severityChartData.map((d) => (
                <span key={d.name} className="inline-flex items-center gap-1.5">
                  <span
                    className="w-2.5 h-2.5 rounded-sm"
                    style={{ backgroundColor: d.color }}
                    aria-hidden="true"
                  />
                  {d.name}: <strong className="tabular-nums">{d.value}</strong>
                </span>
              ))}
            </div>
          </div>

          <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0f1623] p-5">
            <h3 className="text-sm font-bold text-slate-900 dark:text-slate-100 mb-3">
              توزيع الفئات
            </h3>
            <div className="h-52 w-full" dir="ltr">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={categoryChartData}>
                  <XAxis dataKey="name" tick={{ fontSize: 12 }} />
                  <YAxis allowDecimals={false} tick={{ fontSize: 12 }} />
                  <Tooltip />
                  <Bar dataKey="count" fill="#ea580c" radius={[4, 4, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          </div>
        </section>
      )}

      {/* Compare with previous scan */}
      {otherReports.length > 0 && (
        <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0f1623] p-5 no-print">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div className="inline-flex items-center gap-2 text-sm font-bold text-slate-900 dark:text-slate-100">
              <GitCompare className="w-4 h-4 text-orange-600" aria-hidden="true" />
              مقارنة مع تحليل سابق
            </div>
            <select
              value={compareId}
              onChange={(e) => setCompareId(e.target.value)}
              className="rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-900 px-3 py-2 text-xs text-slate-800 dark:text-slate-100"
              aria-label="اختر تحليلًا سابقًا للمقارنة"
            >
              <option value="">اختر تحليلًا سابقًا...</option>
              {otherReports.map((r) => (
                <option key={r.id} value={r.id}>
                  {r.name} ({new Date(r.createdAt).toLocaleDateString('ar-SA')}) — {r.findings.length} نتيجة
                </option>
              ))}
            </select>
          </div>
          {diffSummary && (
            <div className="mt-4 grid grid-cols-3 gap-4 border-t border-slate-100 dark:border-slate-800 pt-4 text-sm tabular-nums">
              <div>
                <span className="text-xs text-slate-500 dark:text-slate-400">تم إصلاحها</span>
                <div className="text-lg font-bold text-emerald-600 dark:text-emerald-400">
                  {diffSummary.fixed.length}
                </div>
              </div>
              <div>
                <span className="text-xs text-slate-500 dark:text-slate-400">نتائج جديدة</span>
                <div className="text-lg font-bold text-red-600 dark:text-red-400">
                  {diffSummary.added.length}
                </div>
              </div>
              <div>
                <span className="text-xs text-slate-500 dark:text-slate-400">مستمرة</span>
                <div className="text-lg font-bold text-slate-700 dark:text-slate-200">
                  {diffSummary.remaining.length}
                </div>
              </div>
            </div>
          )}
        </section>
      )}

      {/* Recommendations */}
      <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0f1623] p-6">
        <h2 className="text-sm font-bold text-slate-900 dark:text-slate-100 mb-3">
          التوصيات العامة وخطة المعالجة
        </h2>
        <ul className="list-disc pr-5 space-y-1.5 text-sm text-slate-700 dark:text-slate-300 leading-relaxed">
          {report.recommendations_ar.map((rec, i) => (
            <li key={i}>{rec}</li>
          ))}
        </ul>
      </section>
    </div>
  );
}
