import fs from 'node:fs';
import path from 'node:path';
import { analyzeProject } from '../src/engine/analyzer';
import { SUPPORTED_LANGUAGES } from '../src/engine/constants';
import type { SupportedLanguage } from '../src/engine/types';

interface ExpectedFinding {
  line: number;
  ruleId: string;
}

interface BenchmarkEntry {
  file: string;
  language: SupportedLanguage;
  cwe: string;
  owasp: string;
  expected: ExpectedFinding[];
}

interface LangMetrics {
  tp: number;
  fp: number;
  fn: number;
}

const benchDir = path.resolve(import.meta.dirname, '..', 'benchmarks');
const expectedPath = path.join(benchDir, 'expected.json');
const entries: BenchmarkEntry[] = JSON.parse(fs.readFileSync(expectedPath, 'utf-8'));

const stats: Record<SupportedLanguage, LangMetrics> = {
  python: { tp: 0, fp: 0, fn: 0 },
  javascript: { tp: 0, fp: 0, fn: 0 },
  c: { tp: 0, fp: 0, fn: 0 },
  cpp: { tp: 0, fp: 0, fn: 0 },
};

const details: string[] = [];

for (const entry of entries) {
  const fullPath = path.join(benchDir, entry.file);
  const content = fs.readFileSync(fullPath, 'utf-8');
  const report = analyzeProject(
    [
      {
        id: entry.file,
        name: path.basename(entry.file),
        content,
        manualLanguage: entry.language,
      },
    ],
    entry.file
  );

  const expectedKeys = new Set(entry.expected.map((e) => `${e.ruleId}@${e.line}`));
  const foundKeys = new Set(report.findings.map((f) => `${f.ruleId}@${f.line}`));

  for (const exp of expectedKeys) {
    if (foundKeys.has(exp)) {
      stats[entry.language].tp++;
    } else {
      stats[entry.language].fn++;
      details.push(`  ✗ [FN] ${entry.file}: missed ${exp} (got: ${[...foundKeys].join(', ') || 'none'})`);
    }
  }
  for (const got of foundKeys) {
    if (!expectedKeys.has(got)) {
      stats[entry.language].fp++;
      details.push(`  ✗ [FP] ${entry.file}: unexpected ${got}`);
    }
  }
}

console.log('=== CODSEC v0.1 OWASP/CWE Benchmark Suite ===\n');
console.log(`Files evaluated: ${entries.length} (${SUPPORTED_LANGUAGES.length} languages x 10 files)\n`);
console.log('Language     | TP | FP | FN | Precision | Recall | F1');
console.log('-------------+----+----+----+-----------+--------+-------');

const MIN_METRIC = 0.8;
const failures: string[] = [];

for (const lang of SUPPORTED_LANGUAGES) {
  const s = stats[lang];
  const prec = s.tp + s.fp === 0 ? 1 : s.tp / (s.tp + s.fp);
  const rec = s.tp + s.fn === 0 ? 1 : s.tp / (s.tp + s.fn);
  const f1 = prec + rec === 0 ? 0 : (2 * prec * rec) / (prec + rec);
  console.log(
    `${lang.padEnd(12)} | ${String(s.tp).padStart(2)} | ${String(s.fp).padStart(2)} | ${String(
      s.fn
    ).padStart(2)} | ${(prec * 100).toFixed(1).padStart(8)}% | ${(rec * 100)
      .toFixed(1)
      .padStart(5)}% | ${(f1 * 100).toFixed(1).padStart(5)}%`
  );
  if (prec < MIN_METRIC) {
    failures.push(`${lang} precision ${(prec * 100).toFixed(1)}% < 80%`);
  }
  if (rec < MIN_METRIC) {
    failures.push(`${lang} recall ${(rec * 100).toFixed(1)}% < 80%`);
  }
}

if (details.length > 0) {
  console.log('\nDiscrepancies:');
  for (const d of details) console.log(d);
}

if (failures.length > 0) {
  console.error('\nBenchmark gate FAILED:');
  for (const f of failures) console.error('  ✗ ' + f);
  process.exit(1);
} else {
  console.log('\nBenchmark gate PASSED (Precision & Recall >= 80% for all languages).');
}
