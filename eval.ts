import { buildAIRequest } from '../src/engine/aiEnricher';
import { analyzeProject } from '../src/engine/analyzer';
import { SUPPORTED_LANGUAGES } from '../src/engine/constants';
import type { SupportedLanguage } from '../src/engine/types';
import { LABELED_CORPUS } from '../src/corpus/labeledCorpus';
import { checkZipEntryPreRead, formatSkipSummaryArabic } from '../src/lib/zipGuard';

interface LangStats {
  tp: number;
  fp: number;
  fn: number;
  cleanFailures: number;
}

interface RuleStats {
  tp: number;
  fp: number;
  fn: number;
}

const stats: Record<SupportedLanguage, LangStats> = {
  python: { tp: 0, fp: 0, fn: 0, cleanFailures: 0 },
  javascript: { tp: 0, fp: 0, fn: 0, cleanFailures: 0 },
  c: { tp: 0, fp: 0, fn: 0, cleanFailures: 0 },
  cpp: { tp: 0, fp: 0, fn: 0, cleanFailures: 0 },
};

const ruleStats: Record<string, RuleStats> = {};
function bumpRule(ruleId: string, key: 'tp' | 'fp' | 'fn') {
  if (!ruleStats[ruleId]) {
    ruleStats[ruleId] = { tp: 0, fp: 0, fn: 0 };
  }
  ruleStats[ruleId][key]++;
}

const failures: string[] = [];

console.log('=== CODSEC v0.1 Corpus Evaluation & Regression Suite ===\n');

for (const c of LABELED_CORPUS) {
  const report = analyzeProject(
    [
      {
        id: c.id,
        name: c.fileName,
        content: c.content,
        manualLanguage: c.language,
      },
    ],
    c.id
  );

  // Global invariant: NO finding may ever have a fix language != file language
  for (const f of report.findings) {
    if (f.fixLanguage !== c.language || f.language !== c.language) {
      failures.push(
        `[CROSS-LANG LEAK] ${c.id}: finding ${f.ruleId} fixLanguage=${f.fixLanguage} != ${c.language}`
      );
    }
    if (f.kind === 'bug' && (f.exploitScenario_ar || f.exploitability || f.exposure || f.cwe)) {
      failures.push(
        `[BUG/VULN LEAK] ${c.id}: bug ${f.ruleId} contains security-only fields`
      );
    }
  }

  const foundSet = new Set(report.findings.map((f) => f.ruleId));
  const expectedSet = new Set(c.expectedRuleIds);

  if (c.expectClean) {
    if (foundSet.size > 0) {
      stats[c.language].cleanFailures++;
      stats[c.language].fp += foundSet.size;
      for (const got of foundSet) {
        bumpRule(got, 'fp');
      }
      failures.push(
        `[FALSE POSITIVE on clean] ${c.id}: got ${[...foundSet].join(', ')}`
      );
    }
    continue;
  }

  for (const exp of expectedSet) {
    if (foundSet.has(exp)) {
      stats[c.language].tp++;
      bumpRule(exp, 'tp');
    } else {
      stats[c.language].fn++;
      bumpRule(exp, 'fn');
      failures.push(`[MISSED] ${c.id}: expected ${exp}, got [${[...foundSet].join(', ')}]`);
    }
  }
  for (const got of foundSet) {
    if (!expectedSet.has(got)) {
      stats[c.language].fp++;
      bumpRule(got, 'fp');
      failures.push(`[EXTRA FP] ${c.id}: unexpected ${got}`);
    }
  }
}

// ---------- Mandatory Regression Assertions ----------
function assert(cond: boolean, label: string) {
  if (!cond) {
    failures.push(`[REGRESSION FAIL] ${label}`);
  } else {
    console.log(`PASS: ${label}`);
  }
}

console.log('--- Mandatory Regression Tests ---');

// 1. printo("hello" in Python
{
  const r = analyzeProject([
    { id: 'reg1', name: 'test.py', content: 'printo("hello"', manualLanguage: 'python' },
  ]);
  const syn = r.findings.find((f) => f.ruleId === 'core/syntax-error');
  const typo = r.findings.find((f) => f.ruleId === 'core/builtin-typo');
  assert(!!syn, 'printo("hello" -> SyntaxError detected');
  assert(!!syn && syn.score >= 10 && syn.score <= 25, 'printo("hello" -> SyntaxError score in 10–25');
  assert(!!syn && !syn.exploitScenario_ar, 'printo("hello" -> no exploit scenario');
  assert(!!syn && syn.fixLanguage === 'python', 'printo("hello" -> fix language is python');
  assert(!!typo && typo.explanation_ar.includes('print'), 'printo("hello" -> suggests print');
  assert(r.risk.overallScore <= 25, `printo("hello" -> low overall risk (${r.risk.overallScore}%)`);
  assert(!JSON.stringify(r.findings).includes('isAuth'), 'printo("hello" -> no JS isAuth template leak');
}

// 2. print("hello" in Python
{
  const r = analyzeProject([
    { id: 'reg2', name: 'test.py', content: 'print("hello"', manualLanguage: 'python' },
  ]);
  assert(
    r.findings.length === 1 && r.findings[0].ruleId === 'core/syntax-error',
    'print("hello" -> SyntaxError ONLY'
  );
  assert(r.findings[0]?.score <= 25, 'print("hello" -> low severity score');
  assert(!r.findings[0]?.exploitScenario_ar, 'print("hello" -> no exploit scenario');
}

// 3. printo("hello") in Python
{
  const r = analyzeProject([
    { id: 'reg3', name: 'test.py', content: 'printo("hello")', manualLanguage: 'python' },
  ]);
  const typo = r.findings.find((f) => f.ruleId === 'core/builtin-typo');
  assert(!!typo && typo.afterCode.includes('print("hello")'), 'printo("hello") -> suggests print("hello")');
}

// 4. if (isAuth) { grantAccess(); in JS
{
  const r = analyzeProject([
    { id: 'reg4', name: 'auth.js', content: 'if (isAuth) { grantAccess();', manualLanguage: 'javascript' },
  ]);
  const syn = r.findings.find((f) => f.ruleId === 'core/syntax-error');
  assert(!!syn && syn.fixLanguage === 'javascript', 'JS unclosed brace -> detected with JS fix');
  assert(!!syn && syn.explanation_ar.includes('}'), 'JS unclosed brace -> mentions closing brace }');
}

// 5. eval(userInput) -> CWE-95 vulnerability with exploit scenario
{
  const r = analyzeProject([
    { id: 'reg5', name: 'dyn.js', content: 'eval(userInput);', manualLanguage: 'javascript' },
  ]);
  const ev = r.findings.find((f) => f.ruleId === 'js/eval-exec');
  assert(!!ev && ev.kind === 'vulnerability', 'eval(userInput) -> classified as vulnerability');
  assert(!!ev && ev.cwe === 'CWE-95', 'eval(userInput) -> CWE-95');
  assert(!!ev && !!ev.exploitScenario_ar, 'eval(userInput) -> has exploit scenario');
}

// 6. Unsupported language -> clear Arabic message without crash
{
  const r = analyzeProject([
    { id: 'reg6', name: 'index.php', content: '<?php echo "hi"; ?>' },
  ]);
  assert(
    r.unsupportedFiles.length === 1 &&
      r.unsupportedFiles[0].message_ar.includes('اللغة غير مدعومة في الإصدار 0.1'),
    'Unsupported language (PHP) -> clear Arabic v0.1 message'
  );
  assert(r.findings.length === 0, 'Unsupported language -> zero misleading findings');
}

// 7. Phase 4 — JS intermediate SQLi (CWE-89) & parameterized clean
{
  const vulnCode = 'const q = "SELECT * FROM users WHERE email = \'" + email + "\'";\ndb.query(q);\n';
  const r = analyzeProject([
    { id: 'reg7', name: 'sqli.js', content: vulnCode, manualLanguage: 'javascript' },
  ]);
  const sqli = r.findings.find((f) => f.ruleId === 'js/sql-nosql-injection');
  assert(!!sqli && sqli.cwe === 'CWE-89', 'JS intermediate SQLi -> CWE-89 detected');

  const safeCode = 'const q = "SELECT * FROM users WHERE email = $1";\ndb.query(q, [email]);\n';
  const rSafe = analyzeProject([
    { id: 'reg7b', name: 'safe.js', content: safeCode, manualLanguage: 'javascript' },
  ]);
  assert(rSafe.findings.length === 0, 'JS parameterized SQL query -> 0 findings');
}

// 8. Phase 4 — Python intermediate SQLi (CWE-89)
{
  const code = 'q = f"SELECT * FROM users WHERE email = \'{email}\'"\ncursor.execute(q)\n';
  const r = analyzeProject([
    { id: 'reg8', name: 'sqli.py', content: code, manualLanguage: 'python' },
  ]);
  const sqli = r.findings.find((f) => f.ruleId === 'py/sql-injection');
  assert(!!sqli && sqli.cwe === 'CWE-89', 'Python intermediate SQLi -> CWE-89 detected');
}

// 9. Phase 4 — JS weak-hash (CWE-328)
{
  const code = 'import crypto from "node:crypto";\nconst h = crypto.createHash("md5").update(x).digest("hex");\n';
  const r = analyzeProject([
    { id: 'reg9', name: 'hash.js', content: code, manualLanguage: 'javascript' },
  ]);
  const wh = r.findings.find((f) => f.ruleId === 'js/weak-hash');
  assert(!!wh && wh.cwe === 'CWE-328', 'JS crypto.createHash("md5") -> CWE-328 detected');
}

// 10. Phase 4 — C same-line double-free (CWE-415) & p = NULL clean
{
  const code = 'void f() { char *p = malloc(10); free(p); free(p); }\n';
  const r = analyzeProject([
    { id: 'reg10', name: 'df.c', content: code, manualLanguage: 'c' },
  ]);
  const df = r.findings.find((f) => f.ruleId === 'c/double-free');
  assert(!!df && df.cwe === 'CWE-415', 'C same-line double-free -> CWE-415 detected');

  const safeCode = 'void f(void *p) {\n  free(p);\n  p = NULL;\n  free(p);\n}\n';
  const rSafe = analyzeProject([
    { id: 'reg10b', name: 'df_safe.c', content: safeCode, manualLanguage: 'c' },
  ]);
  assert(rSafe.findings.length === 0, 'C free(p); p = NULL; free(p); -> 0 findings');
}

// 11. Phase 2 — AI request uses x-goog-api-key header (never ?key=), configurable model & secret redaction
{
  const dummyFinding = analyzeProject([
    {
      id: 'reg11',
      name: 'leak.js',
      content:
        'const apiKey = "sk-live-secret1234567890";\nconst aws = "AKIA1234567890ABCDEF";\nconst pk = "-----BEGIN RSA PRIVATE KEY-----\\nabc\\n-----END RSA PRIVATE KEY-----";\nconst password = "superSecretPassword!";\neval(userInput);\n',
      manualLanguage: 'javascript',
    },
  ]).findings.find((f) => f.ruleId === 'js/eval-exec');
  assert(!!dummyFinding, 'AI redaction test fixture produced finding');
  if (dummyFinding) {
    const req = buildAIRequest(
      dummyFinding,
      'const apiKey = "sk-live-secret1234567890";\nconst aws = "AKIA1234567890ABCDEF";\nconst pk = "-----BEGIN RSA PRIVATE KEY-----\\nabc\\n-----END RSA PRIVATE KEY-----";\nconst password = "superSecretPassword!";\neval(userInput);\n',
      'TEST_API_KEY_999',
      'gemini-2.5-flash'
    );
    assert(!req.url.includes('key='), 'AI request URL does NOT contain key= query param');
    assert(req.url.includes('gemini-2.5-flash'), 'AI request URL uses configured model');
    assert(
      req.headers['x-goog-api-key'] === 'TEST_API_KEY_999',
      'AI request sends API key in x-goog-api-key header'
    );
    assert(
      !req.redactedContext.includes('sk-live-secret1234567890') &&
        !req.redactedContext.includes('AKIA1234567890ABCDEF') &&
        !req.redactedContext.includes('superSecretPassword!') &&
        !req.redactedContext.includes('BEGIN RSA PRIVATE KEY') &&
        req.redactedContext.includes('[REDACTED]'),
      'AI context redacts sk-, AKIA, private keys, and hardcoded passwords to [REDACTED]'
    );
  }
}

// 12. Phase 3 — ZIP bomb guard & skip summary
{
  const oversized = checkZipEntryPreRead(
    { name: 'big.js', uncompressedSize: 3 * 1024 * 1024, compressedSize: 10000 },
    0,
    0
  );
  assert(oversized === 'entryTooLarge', 'ZIP guard rejects single entry > 2 MB');

  const overflow = checkZipEntryPreRead(
    { name: 'part.js', uncompressedSize: 1024 * 1024, compressedSize: 500000 },
    1,
    14.5 * 1024 * 1024
  );
  assert(overflow === 'totalTooLarge', 'ZIP guard rejects cumulative size > 15 MB');

  const bomb = checkZipEntryPreRead(
    { name: 'bomb.txt', uncompressedSize: 1024 * 1024, compressedSize: 1024 },
    0,
    0
  );
  assert(bomb === 'suspiciousRatio', 'ZIP guard rejects suspicious compression ratio (>50:1)');

  const binPng = checkZipEntryPreRead({ name: 'img/logo.png', uncompressedSize: 500 }, 0, 0);
  const binExe = checkZipEntryPreRead({ name: 'bin/app.exe', uncompressedSize: 500 }, 0, 0);
  assert(binPng === 'binary' && binExe === 'binary', 'ZIP guard rejects binary extensions (.png, .exe)');

  const summary = formatSkipSummaryArabic({ entryTooLarge: 1, suspiciousRatio: 2, binary: 3 });
  assert(
    summary.includes('تم تجاوز 6 ملف') && summary.includes('نسبة ضغط مشبوهة'),
    'ZIP skip summary renders Arabic counts and reasons'
  );
}

// 13. Empty file regression
{
  const r = analyzeProject([
    { id: 'reg13', name: 'empty.js', content: '', manualLanguage: 'javascript' },
  ]);
  assert(r.findings.length === 0, 'Empty JS file -> 0 findings, no crash');
}

// 14. Phase 1 & 2 — Flow & confidence assertions
{
  const retBranch = analyzeProject([
    {
      id: 'reg14a',
      name: 'ret.c',
      content: '#include <stdlib.h>\nvoid f(int c) {\n  char *p = malloc(4);\n  if (c) { free(p); return; }\n  free(p);\n}\n',
      manualLanguage: 'c',
    },
  ]);
  assert(retBranch.findings.length === 0, 'C if (c) { free(p); return; } free(p); -> 0 findings');

  const loopFree = analyzeProject([
    {
      id: 'reg14b',
      name: 'loop.c',
      content: '#include <stdlib.h>\nvoid f(char *p, int n) {\n  for (int i = 0; i < n; i++) {\n    free(p);\n  }\n}\n',
      manualLanguage: 'c',
    },
  ]);
  const dfLoop = loopFree.findings.find((f) => f.ruleId === 'c/double-free');
  assert(!!dfLoop && dfLoop.confidence === 'low', 'C free(p) inside loop -> low confidence c/double-free');

  const interproc = analyzeProject([
    {
      id: 'reg14c',
      name: 'inter.js',
      content: 'function execSql(db, sql) { return db.query(sql); }\nfunction getUser(db, id) { const q = "SELECT * FROM users WHERE id = " + id; return execSql(db, q); }\n',
      manualLanguage: 'javascript',
    },
  ]);
  const sqlIp = interproc.findings.find((f) => f.ruleId === 'js/sql-nosql-injection');
  assert(
    !!sqlIp && (sqlIp.confidence === 'medium' || sqlIp.confidence === 'high'),
    'JS inter-procedural SQLi -> medium+ confidence'
  );

  const dynHash = analyzeProject([
    {
      id: 'reg14d',
      name: 'dynhash.js',
      content: 'import crypto from "node:crypto";\nexport const h = (algo, d) => crypto.createHash(algo).update(d).digest("hex");\n',
      manualLanguage: 'javascript',
    },
  ]);
  const whDyn = dynHash.findings.find((f) => f.ruleId === 'js/weak-hash');
  assert(!!whDyn && whDyn.confidence === 'low', 'JS createHash(algo) -> low confidence');

  const checksumHash = analyzeProject([
    {
      id: 'reg14e',
      name: 'chk.js',
      content: 'import crypto from "node:crypto";\nexport function fileChecksum(buf) { return crypto.createHash("md5").update(buf).digest("hex"); }\n',
      manualLanguage: 'javascript',
    },
  ]);
  const whChk = checksumHash.findings.find((f) => f.ruleId === 'js/weak-hash');
  assert(
    !!whChk && whChk.confidence === 'low' && whChk.severity !== 'critical',
    'JS checksum md5 -> low confidence and not critical'
  );
}

console.log('\n--- Per-Rule Metrics ---');
console.log('Rule ID                      | TP | FP | FN | Precision | Recall');
console.log('-----------------------------+----+----+----+-----------+-------');
for (const ruleId of Object.keys(ruleStats).sort()) {
  const s = ruleStats[ruleId];
  const prec = s.tp + s.fp === 0 ? 1 : s.tp / (s.tp + s.fp);
  const rec = s.tp + s.fn === 0 ? 1 : s.tp / (s.tp + s.fn);
  console.log(
    `${ruleId.padEnd(28)} | ${String(s.tp).padStart(2)} | ${String(s.fp).padStart(2)} | ${String(
      s.fn
    ).padStart(2)} | ${(prec * 100).toFixed(1).padStart(8)}% | ${(rec * 100)
      .toFixed(1)
      .padStart(5)}%`
  );
}

console.log('\n--- Per-Language Metrics ---');
console.log('Language     | TP | FP | FN | Precision | Recall | F1     | Clean FP');
console.log('-------------+----+----+----+-----------+--------+--------+---------');
const MIN_PRECISION = 0.95;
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
      .padStart(5)}% | ${(f1 * 100).toFixed(1).padStart(5)}% | ${s.cleanFailures}`
  );
  if (prec < MIN_PRECISION) {
    failures.push(
      `[PRECISION GATE FAIL] ${lang}: ${(prec * 100).toFixed(1)}% < ${MIN_PRECISION * 100}%`
    );
  }
}

if (failures.length > 0) {
  console.error('\nFailures detected:');
  for (const f of failures) console.error('  ✗ ' + f);
  process.exit(1);
} else {
  console.log('\nAll corpus checks & regression assertions passed (0 false positives, 0 cross-language leaks, precision >= 95% for all languages)!');
}
