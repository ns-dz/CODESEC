import { detectLanguage } from './languageDetector';
import { parseSource } from './parsers';
import { getRulesForLanguage } from './rules';
import { calculateRiskScore } from './scoring';
import {
  CODSEC_VERSION,
  type FileInput,
  FileScanSummary,
  Finding,
  FindingCategory,
  FindingKind,
  ScanProgressMessage,
  ScanReport,
  SeverityLevel,
  SupportedLanguage,
  ValidationDrop,
} from './types';
import { normalizeLineEndings } from './utils';
import { runValidationGate } from './validationGate';

const SEVERITY_RANK: Record<SeverityLevel, number> = {
  critical: 5,
  high: 4,
  medium: 3,
  low: 2,
  info: 1,
};

function makeId(prefix: string): string {
  if (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function') {
    return `${prefix}-${crypto.randomUUID().slice(0, 8)}`;
  }
  return `${prefix}-${Math.random().toString(36).slice(2, 10)}`;
}

function buildRecommendations(findings: Finding[]): string[] {
  const recs: string[] = [];
  const hasSec = findings.some((f) => f.kind === 'vulnerability');
  const hasSyntax = findings.some((f) => f.category === 'syntax');
  const hasTypo = findings.some((f) => f.ruleId === 'core/builtin-typo');
  const hasInject = findings.some((f) =>
    ['CWE-89', 'CWE-78', 'CWE-95', 'CWE-79'].includes(f.cwe ?? '')
  );
  const hasSecret = findings.some((f) => f.cwe === 'CWE-798');
  const hasMem = findings.some((f) =>
    f.ruleId.startsWith('c/') || f.ruleId.startsWith('cpp/')
  );

  if (hasSyntax) {
    recs.push('أصلح أخطاء الصياغة أولًا ثم أعد الفحص لضمان تحليل تركيبي كامل ودقة عالية.');
  }
  if (hasTypo) {
    recs.push('راجع الأخطاء الإملائية المكتشفة في أسماء الدوال المدمجة لتفادي توقف التشغيل عند التنفيذ.');
  }
  if (hasInject) {
    recs.push('اعتمد مبدأ فصل البيانات عن الشيفرة: استعلامات مُعامَلة (Parameterized) وتنقية المخرجات ومنع التنفيذ الديناميكي.');
  }
  if (hasSecret) {
    recs.push('أزل أي أسرار أو مفاتيح مكتوبة داخل الكود، وبدّل المفاتيح التي سبق كشفها فورًا ثم انقلها إلى متغيرات بيئة.');
  }
  if (hasMem) {
    recs.push('في مشاريع C/C++ فعّل خيارات المترجم (-Wall -Wextra -Werror) وأدوات الفحص الزمني مثل AddressSanitizer وUBSan.');
  }
  if (!hasSec && findings.length === 0) {
    recs.push('لم تُكتشف مشكلات ضمن قواعد الإصدار 0.1. استمر في إجراء مراجعات الكود واختبارات الأمان الدورية.');
  } else if (recs.length === 0) {
    recs.push('رتّب الإصلاحات بدءًا بالنتائج الأعلى خطورة، وأعد الفحص للتحقق من إغلاقها.');
  }
  return recs;
}

export function analyzeProject(
  files: FileInput[],
  reportName = 'تقرير فحص CODSEC',
  onProgress?: (msg: ScanProgressMessage) => void
): ScanReport {
  const start = Date.now();
  onProgress?.({ stage: 'جارٍ استقبال الملفات وتحديد اللغات...', percent: 10 });

  const allFindings: Finding[] = [];
  const allDrops: ValidationDrop[] = [];
  const fileSummaries: FileScanSummary[] = [];
  const unsupportedFiles: Array<{ fileName: string; message_ar: string }> = [];
  const langSet = new Set<SupportedLanguage>();
  const sources: ScanReport['sources'] = [];
  let totalLines = 0;

  for (let fi = 0; fi < files.length; fi++) {
    const file = files[fi];
    const normalized = normalizeLineEndings(file.content);
    const lines = normalized.length === 0 ? [] : normalized.split('\n');
    totalLines += lines.length;

    const detection = detectLanguage(file.name, normalized, file.manualLanguage);
    sources.push({
      fileId: file.id,
      fileName: file.name,
      content: normalized,
      language: detection.detected,
    });

    if (!detection.detected) {
      const msg = detection.message_ar ?? 'اللغة غير مدعومة في الإصدار 0.1';
      unsupportedFiles.push({ fileName: file.name, message_ar: msg });
      fileSummaries.push({
        fileId: file.id,
        fileName: file.name,
        language: null,
        unsupportedMessage_ar: msg,
        lineCount: lines.length,
        syntaxOk: false,
        limitedAccuracy: true,
        findingsCount: 0,
        vulnerabilitiesCount: 0,
        bugsCount: 0,
      });
      continue;
    }

    const language = detection.detected;
    langSet.add(language);

    const basePct = 15 + Math.round((fi / Math.max(1, files.length)) * 65);
    onProgress?.({
      stage: `جارٍ تحليل ${file.name} (${language})...`,
      percent: basePct,
    });

    // Empty file produces 0 findings gracefully
    if (!normalized.trim()) {
      fileSummaries.push({
        fileId: file.id,
        fileName: file.name,
        language,
        lineCount: 0,
        syntaxOk: true,
        limitedAccuracy: false,
        parserUsed: language,
        findingsCount: 0,
        vulnerabilitiesCount: 0,
        bugsCount: 0,
      });
      continue;
    }

    try {
      const parsed = parseSource(normalized, language);
      const ctx = { file: { ...file, content: normalized }, language, parsed };
      const rules = getRulesForLanguage(language);

      onProgress?.({
        stage: `جارٍ فحص قواعد الأمان والأخطاء لـ ${file.name}...`,
        percent: Math.min(82, basePct + 10),
      });

      const rawFindings: Finding[] = [];
      const dedup = new Set<string>();

      for (const rule of rules) {
        // Double defense: never run rule outside its declared languages
        if (!rule.languages.includes(language)) continue;
        let matches = [];
        try {
          matches = rule.detect(ctx);
        } catch {
          // Skip faulty single rule without blocking remaining rules on the file
          continue;
        }
        for (const m of matches) {
          const key = `${rule.id}:${m.line}:${m.symbol ?? ''}`;
          if (dedup.has(key)) continue;
          dedup.add(key);

          const explanation_ar = rule.explain(m, ctx);
          const fixInstructions_ar = rule.fix(m, ctx);

          const finding: Finding = {
            id: makeId('fnd'),
            ruleId: rule.id,
            title_ar: rule.title_ar,
            category: rule.category,
            kind: rule.kind,
            language,
            fileName: file.name,
            fileId: file.id,
            line: m.line,
            column: m.column ?? 1,
            codeLine: m.codeLine,
            beforeCode: m.beforeCode,
            afterCode: m.afterCode,
            fixLanguage: language,
            explanation_ar,
            fixInstructions_ar,
            impact_ar: m.impact_ar,
            severity: m.severity,
            score: m.severityScore,
            confidence: m.confidence,
            references: rule.references,
            status: 'open',
            limitedAccuracy: parsed.limitedAccuracy && rule.category !== 'syntax',
          };

          // Only security vulnerabilities carry CWE/OWASP/exploit fields
          if (rule.kind === 'vulnerability') {
            finding.cwe = rule.cwe;
            finding.owasp = rule.owasp;
            finding.exploitability = m.exploitability;
            finding.exposure = m.exposure;
            finding.exploitScenario_ar = m.exploitScenario_ar;
          }

          rawFindings.push(finding);
        }
      }

      onProgress?.({
        stage: 'جارٍ التحقق من صحة النتائج عبر بوابة التحقق...',
        percent: 88,
      });

      const { accepted, drops } = runValidationGate(rawFindings, parsed.lines, language);
      allDrops.push(...drops);
      allFindings.push(...accepted);

      fileSummaries.push({
        fileId: file.id,
        fileName: file.name,
        language,
        lineCount: parsed.lines.length,
        syntaxOk: parsed.syntaxOk,
        limitedAccuracy: parsed.limitedAccuracy,
        parserUsed: parsed.parserUsed,
        findingsCount: accepted.length,
        vulnerabilitiesCount: accepted.filter((f) => f.kind === 'vulnerability').length,
        bugsCount: accepted.filter((f) => f.kind === 'bug').length,
      });
    } catch {
      unsupportedFiles.push({
        fileName: file.name,
        message_ar: 'تعذر إكمال التحليل التركيبي لهذا الملف؛ تم تجاوزه واستكمال فحص باقي الملفات.',
      });
      fileSummaries.push({
        fileId: file.id,
        fileName: file.name,
        language,
        unsupportedMessage_ar: 'تعذر تحليل الملف',
        lineCount: lines.length,
        syntaxOk: false,
        limitedAccuracy: true,
        findingsCount: 0,
        vulnerabilitiesCount: 0,
        bugsCount: 0,
      });
    }
  }

  // Sort findings: vulnerabilities first, then score desc, then line asc
  allFindings.sort((a, b) => {
    if (a.kind !== b.kind) return a.kind === 'vulnerability' ? -1 : 1;
    if (SEVERITY_RANK[b.severity] !== SEVERITY_RANK[a.severity]) {
      return SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity];
    }
    if (b.score !== a.score) return b.score - a.score;
    if (a.fileName !== b.fileName) return a.fileName.localeCompare(b.fileName);
    return a.line - b.line;
  });

  onProgress?.({ stage: 'جارٍ حساب نسبة الخطورة وتوليد التقرير...', percent: 95 });

  const risk = calculateRiskScore(allFindings);

  const countsBySeverity: Record<SeverityLevel, number> = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    info: 0,
  };
  const countsByCategory: Record<FindingCategory, number> = {
    syntax: 0,
    logic: 0,
    resource: 0,
    security: 0,
    performance: 0,
    quality: 0,
  };
  const countsByKind: Record<FindingKind, number> = {
    vulnerability: 0,
    bug: 0,
  };

  for (const f of allFindings) {
    countsBySeverity[f.severity]++;
    countsByCategory[f.category]++;
    countsByKind[f.kind]++;
  }

  onProgress?.({ stage: 'اكتمل التحليل.', percent: 100 });

  return {
    id: makeId('rpt'),
    name: reportName,
    version: CODSEC_VERSION,
    createdAt: new Date().toISOString(),
    durationMs: Math.max(1, Date.now() - start),
    totalFiles: files.length,
    totalLines,
    languagesDetected: [...langSet],
    unsupportedFiles,
    fileSummaries,
    findings: allFindings,
    validationDrops: allDrops,
    risk,
    countsBySeverity,
    countsByCategory,
    countsByKind,
    recommendations_ar: buildRecommendations(allFindings),
    sources,
  };
}
