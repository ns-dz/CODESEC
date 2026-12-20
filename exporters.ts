import {
  CATEGORY_LABELS_AR,
  CONFIDENCE_LABELS_AR,
  LANGUAGE_LABELS,
  RISK_TIER_COLORS,
  SEVERITY_LABELS_AR,
} from '../engine/constants';
import type { ScanReport } from '../engine/types';
import { escapeHtml } from '../engine/utils';

function triggerDownload(blob: Blob, fileName: string): void {
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = fileName;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function exportReportAsJson(report: ScanReport): void {
  const blob = new Blob([JSON.stringify(report, null, 2)], {
    type: 'application/json;charset=utf-8',
  });
  triggerDownload(blob, `codsec-report-${report.id}.json`);
}

export function buildReportHtml(report: ScanReport): string {
  const tierColor = RISK_TIER_COLORS[report.risk.tier];
  const dateStr = new Date(report.createdAt).toLocaleString('ar-SA');
  const langs =
    report.languagesDetected.map((l) => LANGUAGE_LABELS[l]).join('، ') || 'غير محددة';

  const findingsHtml =
    report.findings.length === 0
      ? `<p style="color:#16a34a;font-weight:600;">لم يتم اكتشاف ثغرات أو أخطاء ضمن قواعد الإصدار 0.1.</p>`
      : report.findings
          .map((f, idx) => {
            const isVuln = f.kind === 'vulnerability';
            return `
<div class="finding">
  <div class="finding-head">
    <strong>${idx + 1}. ${escapeHtml(f.title_ar)}</strong>
    <span>${isVuln ? 'ثغرة أمنية' : 'خطأ برمجي'} · ${escapeHtml(
              SEVERITY_LABELS_AR[f.severity]
            )} (${f.score}/100) · ${escapeHtml(CATEGORY_LABELS_AR[f.category])}</span>
  </div>
  <div class="meta">الملف: <code>${escapeHtml(f.fileName)}</code> · السطر: ${
              f.line
            } · اللغة: ${escapeHtml(LANGUAGE_LABELS[f.language])} · الثقة: ${escapeHtml(
              CONFIDENCE_LABELS_AR[f.confidence]
            )}${isVuln && f.cwe ? ` · ${escapeHtml(f.cwe)}` : ''}</div>
  <p><strong>الوصف:</strong> ${escapeHtml(f.explanation_ar)}</p>
  <p><strong>الأثر:</strong> ${escapeHtml(f.impact_ar)}</p>
  ${
    isVuln && f.exploitScenario_ar
      ? `<p><strong>سيناريو استغلال مبسط:</strong> ${escapeHtml(f.exploitScenario_ar)}</p>`
      : ''
  }
  <p><strong>طريقة الإصلاح:</strong> ${escapeHtml(f.fixInstructions_ar)}</p>
  <div class="code-grid">
    <div><div class="code-label">قبل الإصلاح (${escapeHtml(
      LANGUAGE_LABELS[f.language]
    )})</div><pre dir="ltr">${escapeHtml(f.beforeCode)}</pre></div>
    <div><div class="code-label">بعد الإصلاح (${escapeHtml(
      LANGUAGE_LABELS[f.fixLanguage]
    )})</div><pre dir="ltr">${escapeHtml(f.afterCode)}</pre></div>
  </div>
</div>`;
          })
          .join('\n');

  const recsHtml = report.recommendations_ar
    .map((r) => `<li>${escapeHtml(r)}</li>`)
    .join('');

  return `<!doctype html>
<html lang="ar" dir="rtl">
<head>
<meta charset="UTF-8" />
<title>${escapeHtml(report.name)} — CODSEC v${escapeHtml(report.version)}</title>
<style>
  body { font-family: "Cairo", "Segoe UI", Tahoma, sans-serif; background:#f8fafc; color:#0f172a; margin:0; padding:32px; line-height:1.65; }
  .wrap { max-width:960px; margin:0 auto; background:#fff; border:1px solid #e2e8f0; border-radius:12px; padding:32px; }
  h1, h2 { margin-top:0; }
  .sub { color:#64748b; font-size:13px; margin-bottom:24px; }
  .summary { display:grid; grid-template-columns:repeat(4,1fr); gap:12px; margin-bottom:24px; }
  .kpi { border:1px solid #e2e8f0; border-radius:8px; padding:12px; }
  .kpi .lbl { color:#64748b; font-size:12px; }
  .kpi .val { font-size:22px; font-weight:700; }
  .finding { border:1px solid #e2e8f0; border-radius:8px; padding:16px; margin-bottom:14px; page-break-inside:avoid; }
  .finding-head { display:flex; justify-content:space-between; flex-wrap:wrap; gap:8px; border-bottom:1px solid #f1f5f9; padding-bottom:8px; margin-bottom:8px; }
  .meta { font-size:12px; color:#64748b; margin-bottom:8px; }
  .code-grid { display:grid; grid-template-columns:1fr 1fr; gap:10px; margin-top:8px; }
  .code-label { font-size:11px; color:#475569; margin-bottom:4px; font-weight:600; }
  pre { background:#0f172a; color:#f8fafc; padding:10px; border-radius:6px; overflow:auto; font-size:12px; margin:0; }
  .note { background:#f1f5f9; padding:12px; border-radius:8px; font-size:13px; margin-top:18px; }
  @media print { body { background:#fff; padding:0; } .wrap { border:none; } }
</style>
</head>
<body>
<div class="wrap">
  <h1>CODSEC — ${escapeHtml(report.name)}</h1>
  <div class="sub">الإصدار ${escapeHtml(report.version)} · التاريخ: ${escapeHtml(
    dateStr
  )} · اللغات: ${escapeHtml(langs)} · الملفات: ${report.totalFiles} · الأسطر: ${
    report.totalLines
  } · المدة: ${report.durationMs}ms</div>
  <div class="summary">
    <div class="kpi"><div class="lbl">نسبة الخطورة الإجمالية</div><div class="val" style="color:${tierColor};">${
    report.risk.overallScore
  }% (${escapeHtml(report.risk.tierLabel_ar)})</div></div>
    <div class="kpi"><div class="lbl">الثغرات الأمنية</div><div class="val">${
      report.risk.vulnerabilityCount
    }</div></div>
    <div class="kpi"><div class="lbl">الأخطاء البرمجية</div><div class="val">${
      report.risk.bugCount
    }</div></div>
    <div class="kpi"><div class="lbl">أخطاء الصياغة</div><div class="val">${
      report.risk.syntaxErrorCount
    }</div></div>
  </div>
  <p style="font-size:13px;color:#334155;">${escapeHtml(report.risk.formula_ar)}</p>
  <h2>النتائج التفصيلية (${report.findings.length})</h2>
  ${findingsHtml}
  <h2>التوصيات العامة</h2>
  <ul>${recsHtml}</ul>
  <div class="note"><strong>إخلاء مسؤولية:</strong> ${escapeHtml(
    report.risk.disclaimer_ar
  )}</div>
</div>
</body>
</html>`;
}

export function exportReportAsHtml(report: ScanReport): void {
  const html = buildReportHtml(report);
  const blob = new Blob([html], { type: 'text/html;charset=utf-8' });
  triggerDownload(blob, `codsec-report-${report.id}.html`);
}

/**
 * Triggers a clean RTL PDF/Print view via a hidden iframe (avoids window.open popups).
 */
export function exportReportAsPrintablePdf(report: ScanReport): void {
  const html = buildReportHtml(report);
  const iframe = document.createElement('iframe');
  iframe.style.position = 'fixed';
  iframe.style.right = '0';
  iframe.style.bottom = '0';
  iframe.style.width = '0';
  iframe.style.height = '0';
  iframe.style.border = '0';
  document.body.appendChild(iframe);
  const doc = iframe.contentDocument;
  if (!doc) {
    document.body.removeChild(iframe);
    return;
  }
  doc.open();
  doc.write(html);
  doc.close();
  setTimeout(() => {
    iframe.contentWindow?.focus();
    iframe.contentWindow?.print();
    setTimeout(() => {
      if (iframe.parentNode) document.body.removeChild(iframe);
    }, 1500);
  }, 250);
}
