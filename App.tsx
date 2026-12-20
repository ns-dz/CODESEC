import {
  AlertTriangle,
  FileCode2,
  FileUp,
  History,
  Info,
  Menu,
  Moon,
  Play,
  ScanSearch,
  Settings,
  Sun,
  Trash2,
  Upload,
  WifiOff,
  X,
} from 'lucide-react';
import {
  lazy,
  Suspense,
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
  type DragEvent,
} from 'react';
import { AboutView } from './components/AboutView';
import { HistoryView } from './components/HistoryView';
import { PWAInstallButton } from './components/PWAInstallButton';
import { SettingsView } from './components/SettingsView';

const CodeEditor = lazy(() =>
  import('./components/CodeEditor').then((m) => ({ default: m.CodeEditor }))
);
const ReportView = lazy(() =>
  import('./components/ReportView').then((m) => ({ default: m.ReportView }))
);
import {
  LANGUAGE_LABELS,
  MAX_UPLOAD_BYTES,
} from './engine/constants';
import { detectLanguage } from './engine/languageDetector';
import {
  CODSEC_VERSION,
  type FileInput,
  type LanguageSelection,
  type ScanProgressMessage,
  type ScanReport,
} from './engine/types';
import { useOnlineStatus } from './hooks/useOnlineStatus';
import {
  clearAllLocalData,
  DEFAULT_SETTINGS,
  deleteReport,
  listReports,
  loadSettings,
  saveReport,
  saveSettings,
  type AppSettings,
} from './lib/storage';
import {
  checkZipEntryPreRead,
  formatSkipSummaryArabic,
  MAX_MAIN_THREAD_FALLBACK_LINES,
  MAX_SINGLE_ZIP_ENTRY_BYTES,
  type ZipSkipReason,
} from './lib/zipGuard';

type TabKey = 'scan' | 'report' | 'history' | 'about' | 'settings';

export default function App() {
  const [settings, setSettings] = useState<AppSettings>(() => loadSettings());
  const [activeTab, setActiveTab] = useState<TabKey>('scan');
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  const [reportName, setReportName] = useState('');
  const [fileName, setFileName] = useState('');
  const [code, setCode] = useState<string>('');
  const [manualLang, setManualLang] = useState<LanguageSelection>(
    () => loadSettings().defaultLanguage
  );
  const [uploadedFiles, setUploadedFiles] = useState<FileInput[]>([]);
  const [skipSummary, setSkipSummary] = useState<string>('');
  const [uploadError, setUploadError] = useState<string | null>(null);
  const [isDragging, setIsDragging] = useState(false);

  const [scanning, setScanning] = useState(false);
  const [progress, setProgress] = useState<ScanProgressMessage | null>(null);
  const [currentReport, setCurrentReport] = useState<ScanReport | null>(null);
  const [history, setHistory] = useState<ScanReport[]>([]);
  const [highlightLine, setHighlightLine] = useState<number | null>(null);
  const [showClearConfirm, setShowClearConfirm] = useState(false);

  const workerRef = useRef<Worker | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const isOnline = useOnlineStatus();

  useEffect(() => {
    const root = document.documentElement;
    if (settings.theme === 'dark') {
      root.classList.add('dark');
    } else {
      root.classList.remove('dark');
    }
    saveSettings(settings);
  }, [settings]);

  useEffect(() => {
    listReports().then((items) => setHistory(items));
  }, []);

  // Pure content detection when pasting without an explicit filename
  const liveDetection = useMemo(
    () => detectLanguage(fileName.trim(), code, manualLang),
    [fileName, code, manualLang]
  );

  const cancelScan = useCallback(() => {
    if (workerRef.current) {
      workerRef.current.terminate();
      workerRef.current = null;
    }
    setScanning(false);
    setProgress(null);
  }, []);

  const finalizeReport = useCallback(async (report: ScanReport) => {
    setCurrentReport(report);
    setScanning(false);
    setProgress(null);
    setActiveTab('report');
    await saveReport(report);
    setHistory((prev) => [report, ...prev.filter((r) => r.id !== report.id)]);
  }, []);

  const startScan = useCallback(() => {
    setUploadError(null);

    const hasQueue = uploadedFiles.length > 0;
    if (!hasQueue && !code.trim()) {
      setUploadError('ألصق الكود في المحرر أو ارفع ملفًا / أرشيف ZIP لبدء الفحص.');
      return;
    }

    const detectedName =
      fileName.trim() ||
      (liveDetection.detected === 'python'
        ? 'code.py'
        : liveDetection.detected === 'javascript'
        ? 'code.js'
        : liveDetection.detected === 'cpp'
        ? 'code.cpp'
        : liveDetection.detected === 'c'
        ? 'code.c'
        : 'code.txt');

    const filesToScan: FileInput[] = hasQueue
      ? uploadedFiles
      : [
          {
            id: 'editor-main',
            name: detectedName,
            content: code,
            manualLanguage: manualLang,
          },
        ];

    const totalBytes = filesToScan.reduce(
      (sum, f) => sum + new Blob([f.content]).size,
      0
    );
    if (totalBytes > MAX_UPLOAD_BYTES) {
      setUploadError('حجم الملفات يتجاوز الحد الأقصى المسموح به (15 ميجابايت).');
      return;
    }

    setScanning(true);
    setHighlightLine(null);
    setProgress({ stage: 'جارٍ تهيئة محرك التحليل المحلي...', percent: 5 });

    const finalTitle =
      reportName.trim() ||
      (filesToScan.length === 1
        ? `فحص ${filesToScan[0].name}`
        : `فحص مشروع (${filesToScan.length} ملف)`);

    const runSafeMainThreadFallback = async () => {
      const totalFallbackLines = filesToScan.reduce(
        (sum, f) => sum + (f.content ? f.content.split(/\r\n|\r|\n/).length : 0),
        0
      );
      if (totalFallbackLines > MAX_MAIN_THREAD_FALLBACK_LINES) {
        setScanning(false);
        setProgress(null);
        setUploadError(
          `تعذر تشغيل Web Worker في هذا المتصفح، وحجم الكود (${totalFallbackLines} سطر) يتجاوز حد الفحص البديل الآمن (${MAX_MAIN_THREAD_FALLBACK_LINES} سطر) لمنع تجميد الواجهة.`
        );
        return;
      }
      try {
        const { analyzeProject } = await import('./engine/analyzer');
        const fallbackReport = analyzeProject(filesToScan, finalTitle);
        finalizeReport(fallbackReport);
      } catch {
        setScanning(false);
        setProgress(null);
        setUploadError('تعذر تحميل محرك التحليل المحلي البديل.');
      }
    };

    try {
      const worker = new Worker(
        new URL('./engine/scanWorker.ts', import.meta.url),
        { type: 'module' }
      );
      workerRef.current = worker;

      worker.onmessage = (event) => {
        const msg = event.data;
        if (msg.type === 'progress') {
          setProgress(msg.progress);
        } else if (msg.type === 'done') {
          worker.terminate();
          workerRef.current = null;
          finalizeReport(msg.report);
        } else if (msg.type === 'error') {
          worker.terminate();
          workerRef.current = null;
          setScanning(false);
          setProgress(null);
          setUploadError(msg.message || 'تعذر إتمام الفحص.');
        }
      };

      worker.onerror = () => {
        worker.terminate();
        workerRef.current = null;
        runSafeMainThreadFallback();
      };

      worker.postMessage({
        type: 'scan',
        files: filesToScan,
        reportName: finalTitle,
      });
    } catch {
      runSafeMainThreadFallback();
    }
  }, [uploadedFiles, fileName, code, manualLang, reportName, liveDetection.detected, finalizeReport]);

  const handleFilesSelected = useCallback(
    async (fileList: FileList | null) => {
      if (!fileList || fileList.length === 0) return;
      setUploadError(null);
      setSkipSummary('');

      let totalSize = 0;
      const skipReasons: Partial<Record<ZipSkipReason, number>> = {};
      const recordSkip = (reason: ZipSkipReason) => {
        skipReasons[reason] = (skipReasons[reason] ?? 0) + 1;
      };
      const collected: FileInput[] = [];

      for (const file of Array.from(fileList)) {
        if (file.name.toLowerCase().endsWith('.zip')) {
          try {
            const { default: JSZip } = await import('jszip');
            const zip = await JSZip.loadAsync(await file.arrayBuffer());
            const entries = Object.values(zip.files).filter((e) => !e.dir);
            for (const entry of entries) {
              // Inspect internal metadata BEFORE decompressing to guard against ZIP bombs
              const meta = (
                entry as unknown as {
                  _data?: { uncompressedSize?: number; compressedSize?: number };
                }
              )._data;

              const preReason = checkZipEntryPreRead(
                {
                  name: entry.name,
                  uncompressedSize: meta?.uncompressedSize,
                  compressedSize: meta?.compressedSize,
                },
                collected.length,
                totalSize
              );

              if (preReason) {
                recordSkip(preReason);
                continue;
              }

              try {
                const text = await entry.async('string');
                if (text.includes('\u0000')) {
                  recordSkip('binaryContent');
                  continue;
                }
                const entryBytes = new Blob([text]).size;
                if (entryBytes > MAX_SINGLE_ZIP_ENTRY_BYTES) {
                  recordSkip('entryTooLarge');
                  continue;
                }
                if (totalSize + entryBytes > MAX_UPLOAD_BYTES) {
                  recordSkip('totalTooLarge');
                  continue;
                }
                totalSize += entryBytes;
                collected.push({
                  id: `zip-${entry.name}-${collected.length}`,
                  name: entry.name,
                  content: text,
                  manualLanguage: 'auto',
                });
              } catch {
                recordSkip('readError');
              }
            }
          } catch {
            setUploadError('تعذر قراءة ملف ZIP. تأكد من سلامة الأرشيف.');
            return;
          }
        } else {
          if (totalSize + file.size > MAX_UPLOAD_BYTES) {
            setUploadError('حجم الملفات المرفوعة يتجاوز الحد الأقصى (15 ميجابايت).');
            return;
          }
          totalSize += file.size;
          const text = await file.text();
          collected.push({
            id: `file-${file.name}-${collected.length}`,
            name: file.name,
            content: text,
            manualLanguage: manualLang === 'auto' ? 'auto' : manualLang,
          });
        }
      }

      setSkipSummary(formatSkipSummaryArabic(skipReasons));

      if (collected.length === 0) {
        const reasonText = formatSkipSummaryArabic(skipReasons);
        setUploadError(
          reasonText
            ? `لم يُعثر على ملفات نصية صالحة للفحص. ${reasonText}`
            : 'لم يُعثر على ملفات نصية صالحة للفحص داخل الاختيار.'
        );
        return;
      }

      if (collected.length === 1) {
        setUploadedFiles([]);
        setFileName(collected[0].name);
        setCode(collected[0].content);
        if (!reportName.trim()) setReportName(`فحص ${collected[0].name}`);
      } else {
        setUploadedFiles(collected);
        if (!reportName.trim()) setReportName(`فحص مشروع (${collected.length} ملف)`);
      }
    },
    [manualLang, reportName]
  );

  const handleDrop = (e: DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    setIsDragging(false);
    handleFilesSelected(e.dataTransfer.files);
  };

  const handleRemoveQueueFile = (id: string) => {
    setUploadedFiles((prev) => prev.filter((f) => f.id !== id));
  };

  const handleClearEditor = () => {
    setCode('');
    setFileName('');
    setReportName('');
    setUploadedFiles([]);
    setSkipSummary('');
    setUploadError(null);
    setHighlightLine(null);
  };

  const handleUpdateReport = async (updated: ScanReport) => {
    setCurrentReport(updated);
    await saveReport(updated);
    setHistory((prev) => prev.map((r) => (r.id === updated.id ? updated : r)));
  };

  const handleDeleteHistory = async (id: string) => {
    await deleteReport(id);
    setHistory((prev) => prev.filter((r) => r.id !== id));
    if (currentReport?.id === id) setCurrentReport(null);
  };

  const handleClearAllData = async () => {
    await clearAllLocalData();
    setHistory([]);
    setCurrentReport(null);
    setSettings(DEFAULT_SETTINGS);
    setShowClearConfirm(false);
  };

  const handleJumpToLine = (targetFileName: string, line: number) => {
    if (currentReport) {
      const src = currentReport.sources.find((s) => s.fileName === targetFileName);
      if (src) {
        setFileName(src.fileName);
        setCode(src.content);
        setManualLang(src.language ?? 'auto');
        setUploadedFiles([]);
      }
    }
    setHighlightLine(line);
    setActiveTab('scan');
  };

  const navItems: Array<{
    key: TabKey;
    label: string;
    icon: typeof ScanSearch;
    badge?: number;
  }> = [
    { key: 'scan', label: 'مساحة الفحص', icon: ScanSearch },
    {
      key: 'report',
      label: 'التقرير',
      icon: FileCode2,
      badge: currentReport ? currentReport.findings.length : undefined,
    },
    {
      key: 'history',
      label: 'السجل',
      icon: History,
      badge: history.length > 0 ? history.length : undefined,
    },
    { key: 'about', label: 'عن الأداة', icon: Info },
    { key: 'settings', label: 'الإعدادات', icon: Settings },
  ];

  const queueBytes = useMemo(
    () =>
      (uploadedFiles.length > 0
        ? uploadedFiles
        : [{ content: code }]
      ).reduce((sum, f) => sum + f.content.length, 0),
    [uploadedFiles, code]
  );

  const lineCount = useMemo(
    () => (code ? code.split(/\r\n|\r|\n/).length : 0),
    [code]
  );

  const sidebarContent = (
    <div className="flex flex-col h-full">
      {/* Brand Lockup */}
      <div className="h-16 px-5 flex items-center justify-between border-b border-slate-200 dark:border-slate-800/80 shrink-0">
        <button
          type="button"
          onClick={() => {
            setActiveTab('scan');
            setMobileMenuOpen(false);
          }}
          className="inline-flex items-center gap-3 cursor-pointer"
        >
          <img
            src="/assets/aistudio/Orange_Minimalist_Fingerprint_Logo_23084cd1.png"
            alt="شعار CODSEC"
            className="w-8 h-8 object-contain dark:invert"
          />
          <span className="text-lg font-bold tracking-tight text-slate-900 dark:text-slate-100">
            CODSEC
          </span>
        </button>
        <span className="text-[11px] font-mono text-slate-400 dark:text-slate-500">
          v{CODSEC_VERSION}
        </span>
      </div>

      {/* Navigation */}
      <nav className="flex-1 px-3 py-5 space-y-1 overflow-y-auto" aria-label="التنقل الرئيسي">
        {navItems.map((item) => {
          const Icon = item.icon;
          const active = activeTab === item.key;
          return (
            <button
              key={item.key}
              type="button"
              onClick={() => {
                setActiveTab(item.key);
                setMobileMenuOpen(false);
              }}
              className={`w-full flex items-center justify-between gap-3 px-3.5 py-2.5 rounded-lg text-sm font-semibold transition-colors cursor-pointer ${
                active
                  ? 'bg-orange-50 text-orange-700 dark:bg-orange-950/40 dark:text-orange-400'
                  : 'text-slate-600 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800/70 hover:text-slate-900 dark:hover:text-slate-100'
              }`}
            >
              <span className="inline-flex items-center gap-2.5">
                <Icon className="w-4 h-4 shrink-0" aria-hidden="true" />
                {item.label}
              </span>
              {item.badge !== undefined && (
                <span className="text-xs font-mono tabular-nums text-slate-400 dark:text-slate-500">
                  {item.badge}
                </span>
              )}
            </button>
          );
        })}
      </nav>

      {/* Bottom Utilities */}
      <div className="p-4 border-t border-slate-200 dark:border-slate-800/80 space-y-2.5 shrink-0">
        <div className="flex items-center justify-center">
          <PWAInstallButton />
        </div>
        <button
          type="button"
          onClick={() =>
            setSettings((prev) => ({
              ...prev,
              theme: prev.theme === 'dark' ? 'light' : 'dark',
            }))
          }
          className="w-full flex items-center justify-center gap-2 rounded-lg border border-slate-200 dark:border-slate-800 px-3 py-2 text-xs font-semibold text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors cursor-pointer"
        >
          {settings.theme === 'dark' ? (
            <>
              <Sun className="w-3.5 h-3.5" aria-hidden="true" />
              الوضع الفاتح
            </>
          ) : (
            <>
              <Moon className="w-3.5 h-3.5" aria-hidden="true" />
              الوضع الداكن
            </>
          )}
        </button>
        <p className="text-[11px] text-center text-slate-400 dark:text-slate-500 leading-relaxed">
          تحليل ساكن محلي بالكامل
        </p>
      </div>
    </div>
  );

  return (
    <div className="min-h-screen flex bg-[#f6f7f9] dark:bg-[#090d16] text-slate-900 dark:text-slate-100">
      {/* Desktop Fixed Right Sidebar (RTL Start) */}
      <aside className="hidden lg:flex lg:flex-col lg:w-60 lg:shrink-0 border-l border-slate-200 dark:border-slate-800/80 bg-white dark:bg-[#0f1623] sticky top-0 h-screen no-print">
        {sidebarContent}
      </aside>

      {/* Mobile Drawer */}
      {mobileMenuOpen && (
        <div className="fixed inset-0 z-50 lg:hidden flex">
          <div className="w-64 bg-white dark:bg-[#0f1623] h-full border-l border-slate-200 dark:border-slate-800 shadow-2xl">
            {sidebarContent}
          </div>
          <button
            type="button"
            className="flex-1 bg-black/40 cursor-pointer"
            onClick={() => setMobileMenuOpen(false)}
            aria-label="إغلاق القائمة"
          />
        </div>
      )}

      {/* Main Workspace Area */}
      <div className="flex-1 flex flex-col min-w-0">
        {/* Mobile Header */}
        <header className="lg:hidden sticky top-0 z-40 h-14 px-4 flex items-center justify-between border-b border-slate-200 dark:border-slate-800 bg-white/95 dark:bg-[#0f1623]/95 backdrop-blur-sm no-print">
          <div className="inline-flex items-center gap-2.5">
            <img
              src="/assets/aistudio/Orange_Minimalist_Fingerprint_Logo_23084cd1.png"
              alt="شعار CODSEC"
              className="w-7 h-7 object-contain dark:invert"
            />
            <span className="text-base font-bold text-slate-900 dark:text-slate-100">
              CODSEC
            </span>
          </div>
          <button
            type="button"
            onClick={() => setMobileMenuOpen(true)}
            className="p-2 rounded-lg text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
            aria-label="فتح القائمة"
          >
            <Menu className="w-5 h-5" aria-hidden="true" />
          </button>
        </header>

        <main className="flex-1 w-full max-w-6xl mx-auto px-4 sm:px-8 py-6 sm:py-8">
          {activeTab === 'scan' && (
            <div className="space-y-6">
              {/* Clean Workbench Header */}
              <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
                <div>
                  <h1 className="text-2xl font-bold text-slate-900 dark:text-slate-100">
                    مساحة الفحص
                  </h1>
                  <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">
                    الصق الكود أو ارفع ملفات المشروع لفحص كامل دون مغادرة جهازك.
                  </p>
                </div>

                <div className="flex items-center gap-2.5 shrink-0">
                  <button
                    type="button"
                    onClick={() => fileInputRef.current?.click()}
                    className="inline-flex items-center gap-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0f1623] px-4 py-2.5 text-sm font-semibold text-slate-800 dark:text-slate-100 hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors cursor-pointer whitespace-nowrap"
                  >
                    <FileUp className="w-4 h-4" aria-hidden="true" />
                    رفع ملفات / ZIP
                  </button>
                  <button
                    type="button"
                    onClick={startScan}
                    disabled={scanning}
                    className="inline-flex items-center gap-2 rounded-lg bg-orange-600 px-6 py-2.5 text-sm font-bold text-white hover:bg-orange-700 transition-colors cursor-pointer disabled:opacity-50 whitespace-nowrap"
                  >
                    <Play className="w-4 h-4" aria-hidden="true" />
                    {scanning ? 'جارٍ الفحص...' : 'افحص الكود'}
                  </button>
                </div>
              </div>

              <input
                ref={fileInputRef}
                type="file"
                multiple
                onChange={(e) => handleFilesSelected(e.target.files)}
                className="hidden"
              />

              {/* Progress Bar */}
              {scanning && progress && (
                <div className="rounded-xl border border-orange-200 dark:border-orange-900/60 bg-white dark:bg-[#0f1623] p-5">
                  <div className="flex items-center justify-between gap-4 mb-2.5">
                    <span className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                      {progress.stage}
                    </span>
                    <div className="flex items-center gap-3">
                      <span className="text-xs font-bold font-mono tabular-nums text-orange-600 dark:text-orange-400">
                        {progress.percent}%
                      </span>
                      <button
                        type="button"
                        onClick={cancelScan}
                        className="text-xs font-semibold text-slate-500 hover:text-red-600 cursor-pointer"
                      >
                        إلغاء
                      </button>
                    </div>
                  </div>
                  <div className="h-1.5 rounded-full bg-slate-200 dark:bg-slate-800 overflow-hidden">
                    <div
                      className="h-full bg-orange-600 transition-all duration-200"
                      style={{ width: `${progress.percent}%` }}
                    />
                  </div>
                </div>
              )}

              {/* Error Banner */}
              {uploadError && (
                <div className="rounded-xl border border-red-200 dark:border-red-900/60 bg-red-50 dark:bg-red-950/30 p-4 text-sm text-red-800 dark:text-red-200 flex items-start gap-2.5">
                  <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" aria-hidden="true" />
                  <span>{uploadError}</span>
                </div>
              )}

              {/* Unified Control Strip above Editor */}
              <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0f1623] p-4 flex flex-wrap items-center justify-between gap-3">
                <div className="flex flex-wrap items-center gap-2.5 flex-1 min-w-0">
                  <input
                    type="text"
                    value={reportName}
                    onChange={(e) => setReportName(e.target.value)}
                    placeholder="عنوان التقرير (اختياري)"
                    className="rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-900 px-3 py-2 text-xs text-slate-900 dark:text-slate-100 w-48 focus:outline-none focus:border-orange-500"
                    aria-label="عنوان التقرير"
                  />
                  <input
                    type="text"
                    value={fileName}
                    onChange={(e) => setFileName(e.target.value)}
                    placeholder="اسم الملف (اختياري)"
                    dir="ltr"
                    className="rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-900 px-3 py-2 text-xs font-mono text-slate-900 dark:text-slate-100 w-40 focus:outline-none focus:border-orange-500"
                    aria-label="اسم الملف"
                  />
                  <select
                    value={manualLang}
                    onChange={(e) => setManualLang(e.target.value as LanguageSelection)}
                    className="rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-900 px-3 py-2 text-xs font-semibold text-slate-800 dark:text-slate-100 focus:outline-none focus:border-orange-500"
                    aria-label="لغة البرمجة"
                  >
                    <option value="auto">كشف تلقائي</option>
                    <option value="python">Python</option>
                    <option value="javascript">JavaScript</option>
                    <option value="cpp">C++</option>
                    <option value="c">C</option>
                  </select>
                </div>

                <div className="flex items-center gap-3 text-xs text-slate-500 dark:text-slate-400">
                  {uploadedFiles.length === 0 && code.trim() && (
                    <span>
                      {liveDetection.detected ? (
                        <>
                          اللغة:{' '}
                          <strong className="text-slate-800 dark:text-slate-200">
                            {LANGUAGE_LABELS[liveDetection.detected]}
                          </strong>
                        </>
                      ) : (
                        <span className="text-amber-600 dark:text-amber-400 font-semibold">
                          غير محددة
                        </span>
                      )}
                    </span>
                  )}
                  {(code.length > 0 || uploadedFiles.length > 0) && (
                    <button
                      type="button"
                      onClick={handleClearEditor}
                      className="inline-flex items-center gap-1 text-slate-500 hover:text-red-600 transition-colors cursor-pointer"
                    >
                      <Trash2 className="w-3.5 h-3.5" aria-hidden="true" />
                      تفريغ
                    </button>
                  )}
                </div>
              </div>

              {/* Editor or File Queue inside Drag-and-Drop Zone */}
              <div
                onDragOver={(e) => {
                  e.preventDefault();
                  setIsDragging(true);
                }}
                onDragLeave={() => setIsDragging(false)}
                onDrop={handleDrop}
                className={`relative rounded-xl transition-all ${
                  isDragging ? 'ring-2 ring-orange-500 ring-offset-2 dark:ring-offset-[#090d16]' : ''
                }`}
              >
                {isDragging && (
                  <div className="absolute inset-0 z-20 rounded-xl bg-orange-600/10 backdrop-blur-[2px] border-2 border-dashed border-orange-500 flex flex-col items-center justify-center pointer-events-none">
                    <Upload className="w-8 h-8 text-orange-600 mb-2" aria-hidden="true" />
                    <span className="text-sm font-bold text-orange-700 dark:text-orange-300">
                      أفلت الملفات أو أرشيف ZIP هنا لبدء التحليل
                    </span>
                  </div>
                )}

                {uploadedFiles.length > 0 ? (
                  <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0f1623] overflow-hidden">
                    <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-3">
                      <div>
                        <h2 className="text-sm font-bold text-slate-900 dark:text-slate-100">
                          الملفات الجاهزة للفحص ({uploadedFiles.length})
                        </h2>
                        {skipSummary && (
                          <p className="text-xs text-amber-700 dark:text-amber-300 mt-1">
                            {skipSummary}
                          </p>
                        )}
                      </div>
                      <button
                        type="button"
                        onClick={() => setUploadedFiles([])}
                        className="text-xs font-semibold text-slate-600 dark:text-slate-300 hover:text-orange-600 cursor-pointer"
                      >
                        العودة لمحرر الكود
                      </button>
                    </div>
                    <div className="max-h-[420px] overflow-y-auto divide-y divide-slate-100 dark:divide-slate-800/80">
                      {uploadedFiles.map((f) => {
                        const d = detectLanguage(f.name, f.content, f.manualLanguage);
                        return (
                          <div
                            key={f.id}
                            className="px-5 py-2.5 flex items-center justify-between gap-4 text-xs hover:bg-slate-50 dark:hover:bg-slate-800/40"
                          >
                            <span className="font-mono truncate text-slate-800 dark:text-slate-200">
                              {f.name}
                            </span>
                            <div className="flex items-center gap-3 shrink-0">
                              <span
                                className={
                                  d.detected
                                    ? 'text-slate-500 dark:text-slate-400'
                                    : 'text-amber-600 dark:text-amber-400'
                                }
                              >
                                {d.detected ? LANGUAGE_LABELS[d.detected] : 'غير مدعومة'}
                              </span>
                              <button
                                type="button"
                                onClick={() => handleRemoveQueueFile(f.id)}
                                className="text-slate-400 hover:text-red-600 cursor-pointer"
                                aria-label={`إزالة ${f.name}`}
                              >
                                <X className="w-3.5 h-3.5" aria-hidden="true" />
                              </button>
                            </div>
                          </div>
                        );
                      })}
                    </div>
                  </div>
                ) : (
                  <Suspense
                    fallback={
                      <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0f1623] h-[460px] flex items-center justify-center text-sm text-slate-500 dark:text-slate-400">
                        جارٍ تحميل محرر الكود...
                      </div>
                    }
                  >
                    <CodeEditor
                      value={code}
                      onChange={(val) => {
                        setCode(val);
                        setHighlightLine(null);
                      }}
                      language={liveDetection.detected}
                      darkMode={settings.theme === 'dark'}
                      highlightLine={highlightLine}
                      minHeight="460px"
                      placeholder="الصق الكود البرمجي هنا (Python أو JavaScript أو C++ أو C) أو اسحب وأفلت ملفًا أو أرشيف ZIP..."
                    />
                  </Suspense>
                )}
              </div>

              {/* Quiet Editor Status Footer */}
              <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-slate-500 dark:text-slate-400 px-1 tabular-nums">
                <div>
                  {uploadedFiles.length > 0
                    ? `${uploadedFiles.length} ملف في قائمة الفحص`
                    : `${lineCount} سطر`}
                  <span className="mx-2" aria-hidden="true">·</span>
                  {(queueBytes / 1024).toFixed(1)} KB / 15 MB
                </div>
                <div>
                  اللغات المدعومة في الإصدار {CODSEC_VERSION}: Python · JavaScript · C++ · C
                </div>
              </div>
            </div>
          )}

          {activeTab === 'report' &&
            (currentReport ? (
              <Suspense
                fallback={
                  <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0f1623] p-14 text-center text-sm text-slate-500 dark:text-slate-400">
                    جارٍ تحميل التقرير...
                  </div>
                }
              >
                <ReportView
                  report={currentReport}
                  history={history}
                  settings={settings}
                  onUpdateReport={handleUpdateReport}
                  onJumpToLine={handleJumpToLine}
                  onGoToScan={() => setActiveTab('scan')}
                />
              </Suspense>
            ) : (
              <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0f1623] p-14 text-center">
                <FileCode2 className="w-9 h-9 text-slate-400 mx-auto mb-3" aria-hidden="true" />
                <h2 className="text-base font-bold text-slate-900 dark:text-slate-100">
                  لا يوجد تقرير مفتوح حاليًا
                </h2>
                <p className="mt-1.5 text-sm text-slate-500 dark:text-slate-400">
                  ابدأ فحصًا جديدًا أو افتح تقريرًا محفوظًا من السجل.
                </p>
                <button
                  type="button"
                  onClick={() => setActiveTab('scan')}
                  className="mt-5 rounded-lg bg-orange-600 px-5 py-2.5 text-xs font-bold text-white hover:bg-orange-700 cursor-pointer"
                >
                  الانتقال إلى مساحة الفحص
                </button>
              </div>
            ))}

          {activeTab === 'history' && (
            <HistoryView
              reports={history}
              onOpenReport={(r) => {
                setCurrentReport(r);
                setActiveTab('report');
              }}
              onDeleteReport={handleDeleteHistory}
              onClearAll={() => setShowClearConfirm(true)}
              onGoToScan={() => setActiveTab('scan')}
            />
          )}

          {activeTab === 'about' && <AboutView />}

          {activeTab === 'settings' && (
            <SettingsView
              settings={settings}
              onChange={setSettings}
              onClearAllData={() => setShowClearConfirm(true)}
              historyCount={history.length}
            />
          )}
        </main>
      </div>

      {/* Confirm clear all data modal */}
      {showClearConfirm && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/50 p-4">
          <div className="w-full max-w-sm rounded-xl bg-white dark:bg-[#0f1623] border border-slate-200 dark:border-slate-800 p-6 space-y-4">
            <div className="flex items-start justify-between gap-2">
              <h2 className="text-base font-bold text-slate-900 dark:text-slate-100">
                تأكيد مسح كل البيانات
              </h2>
              <button
                type="button"
                onClick={() => setShowClearConfirm(false)}
                className="text-slate-400 hover:text-slate-600 cursor-pointer"
                aria-label="إغلاق"
              >
                <X className="w-4 h-4" aria-hidden="true" />
              </button>
            </div>
            <p className="text-sm text-slate-600 dark:text-slate-300 leading-relaxed">
              سيُحذف سجل التحليلات بالكامل وجميع الإعدادات والمفاتيح المحفوظة محليًا، ولا
              يمكن التراجع عن هذا الإجراء.
            </p>
            <div className="flex items-center justify-end gap-2">
              <button
                type="button"
                onClick={() => setShowClearConfirm(false)}
                className="rounded-lg border border-slate-300 dark:border-slate-700 px-4 py-2 text-xs font-semibold text-slate-700 dark:text-slate-200 cursor-pointer"
              >
                إلغاء
              </button>
              <button
                type="button"
                onClick={handleClearAllData}
                className="rounded-lg bg-red-600 px-4 py-2 text-xs font-semibold text-white hover:bg-red-700 cursor-pointer"
              >
                مسح نهائي
              </button>
            </div>
          </div>
        </div>
      )}

      {!isOnline && (
        <div
          role="status"
          className="fixed bottom-4 left-4 z-50 inline-flex items-center gap-2 rounded-lg bg-amber-600 px-3.5 py-2 text-xs font-semibold text-white"
        >
          <WifiOff className="w-3.5 h-3.5" aria-hidden="true" />
          وضع عدم الاتصال — الفحص المحلي يعمل بشكل طبيعي
        </div>
      )}
    </div>
  );
}
