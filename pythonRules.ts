import type { RuleDefinition } from '../types';
import { makeRegexMatches } from './helpers';

export const pythonRules: RuleDefinition[] = [
  // ---------- Security ----------
  {
    id: 'py/eval-exec',
    title_ar: 'تنفيذ كود ديناميكي غير آمن (eval / exec)',
    category: 'security',
    kind: 'vulnerability',
    languages: ['python'],
    defaultSeverity: 'critical',
    defaultScore: 90,
    cwe: 'CWE-95',
    owasp: 'A03:2021 Injection',
    references: ['https://cwe.mitre.org/data/definitions/95.html'],
    detect: (ctx) =>
      makeRegexMatches(ctx, /\b(eval|exec)\s*\(/, {
        score: 90,
        severity: 'critical',
        impact_ar: 'تنفيذ شيفرة عشوائية بصلاحيات التطبيق',
        exploitability: 'high',
        exposure: 'direct',
        symbolFrom: (m) => m[1],
        exploitScenario: (_line, m) =>
          `إذا مرّر مستخدم مدخلًا غير موثوق إلى الدالة ${m[1]}() فيمكنه تنفيذ أوامر بايثون عشوائية داخل الخادم.`,
        transformAfter: (orig, m) =>
          orig.replace(
            new RegExp(`\\b${m[1]}\\s*\\(([^)]*)\\)`),
            m[1] === 'eval' ? 'ast.literal_eval($1)' : '# استبدل exec بمنطق محدد وآمن'
          ),
      }),
    explain: (m) =>
      `يستخدم السطر ${m.line} الدالة الخطرة ${m.symbol}() التي تفسّر النص وتنفّذه ككود Python مباشر.`,
    fix: (m) =>
      m.symbol === 'eval'
        ? 'استخدم ast.literal_eval() لقراءة القيم الحرفية الآمنة أو json.loads() للبيانات المهيكلة بدل eval().'
        : 'تجنّب exec() واستبدلها بقاموس دوال مسموحة (allowlist) أو منطق برمجي صريح.',
  },
  {
    id: 'py/sql-injection',
    title_ar: 'حقن SQL محتمل عبر تنسيق السلاسل النصية',
    category: 'security',
    kind: 'vulnerability',
    languages: ['python'],
    defaultSeverity: 'critical',
    defaultScore: 88,
    cwe: 'CWE-89',
    owasp: 'A03:2021 Injection',
    references: ['https://cwe.mitre.org/data/definitions/89.html'],
    detect(ctx) {
      // 1. Direct inline dynamic SQL inside .execute(...) (ignore occurrences inside string literals)
      const direct = makeRegexMatches(
        ctx,
        /\.execute(?:many)?\s*\(\s*(?:f["']|["'][^"']*["']\s*%|["'][^"']*["']\s*\.format\s*\(|["'][^"']*["']\s*\+)/,
        {
          useNoCommentLines: true,
          score: 88,
          severity: 'critical',
          impact_ar: 'تسريب أو تعديل أو حذف بيانات قاعدة البيانات',
          exploitability: 'high',
          exposure: 'direct',
          exploitScenario: () =>
            'يمكن لمدخلات المستخدم المدمجة نصيًا داخل استعلام SQL تغيير بنية الاستعلام وتجاوز قيود الوصول أو قراءة جداول حساسة.',
          transformAfter: (orig) =>
            orig.replace(
              /\.execute(?:many)?\s*\([^)]*\)/,
              '.execute("SELECT * FROM users WHERE id = ?", (user_id,))'
            ),
        }
      ).filter((m) => {
        const masked = ctx.parsed.maskedLines[m.line - 1] ?? '';
        return /^\.execute(?:many)?\s*\(/.test(masked.slice(Math.max(0, (m.column ?? 1) - 1)));
      });

      // 2. Intra-scope taint tracking for intermediate SQL variables
      const SQL_KW = /\b(?:SELECT|INSERT|UPDATE|DELETE)\b/i;
      const reportedLines = new Set(direct.map((m) => m.line));
      const taintedMatches: ReturnType<typeof makeRegexMatches> = [];
      let taintedVars = new Map<string, number>();

      for (let i = 0; i < ctx.parsed.noCommentLines.length; i++) {
        const line = ctx.parsed.noCommentLines[i];
        const maskedLine = ctx.parsed.maskedLines[i] ?? '';
        const trimmed = line.trim();
        if (!trimmed) continue;

        // Reset local taint scope when entering a new top-level/function definition
        if (/^(?:async\s+)?def\s+\w+\s*\(/.test(trimmed)) {
          taintedVars = new Map<string, number>();
          continue;
        }

        // Assignment check: q = f"SELECT ..." | q = "SELECT %s" % x | q = "SELECT {}".format(x) | q = "SELECT " + x
        const assignM = trimmed.match(/^([a-zA-Z_]\w*)\s*=(?!=)\s*(.+)$/);
        if (assignM && /^\s*[a-zA-Z_]\w*\s*=(?!=)/.test(maskedLine)) {
          const varName = assignM[1];
          const rhs = assignM[2];
          const isDynamic =
            SQL_KW.test(rhs) &&
            (/^\s*f["']/.test(rhs) ||
              /["']\s*%/.test(rhs) ||
              /\.format\s*\(/.test(rhs) ||
              /["']\s*\+|\+\s*["']/.test(rhs));
          if (isDynamic) {
            taintedVars.set(varName, i + 1);
          } else {
            taintedVars.delete(varName);
          }
          continue;
        }

        // Sink check: cursor.execute(q) with single argument (not parameterized execute(q, params))
        const execM = maskedLine.trim().match(/\.execute(?:many)?\s*\(\s*([a-zA-Z_]\w*)\s*\)/);
        if (execM && !reportedLines.has(i + 1)) {
          const argName = execM[1];
          if (taintedVars.has(argName)) {
            const origLine = ctx.parsed.lines[i] ?? '';
            const srcLine = taintedVars.get(argName) ?? i + 1;
            reportedLines.add(i + 1);
            taintedMatches.push({
              line: i + 1,
              column: 1,
              codeLine: origLine,
              symbol: argName,
              detail: `المتغير "${argName}" بُني بتنسيق/دمج نصي في السطر ${srcLine} ثم مُرّر إلى execute()`,
              beforeCode: origLine,
              afterCode: origLine.replace(
                /\.execute(?:many)?\s*\([^)]*\)/,
                '.execute("SELECT * FROM users WHERE id = ?", (user_id,))'
              ),
              severityScore: 86,
              severity: 'critical',
              confidence: 'medium',
              impact_ar: 'تسريب أو تعديل أو حذف بيانات قاعدة البيانات',
              exploitability: 'high',
              exposure: 'direct',
              exploitScenario_ar: `المتغير "${argName}" يحتوي على استعلام SQL غير معامَل، ما يتيح لمدخلات المستخدم تغيير بنية الاستعلام.`,
            });
          }
        }
      }

      return [...direct, ...taintedMatches];
    },
    explain: (m) =>
      m.detail
        ? `في السطر ${m.line}: ${m.detail}.`
        : `في السطر ${m.line} يتم تمرير استعلام SQL مبني ديناميكيًا (f-string أو % أو .format أو دمج نصوص) إلى execute().`,
    fix: () =>
      'استخدم الاستعلامات المُعامَلة (Parameterized Queries) بتمرير القيم في معامل منفصل (tuple) بدل دمجها داخل نص الاستعلام.',
  },
  {
    id: 'py/command-injection-shell',
    title_ar: 'حقن أوامر النظام (shell=True أو os.system)',
    category: 'security',
    kind: 'vulnerability',
    languages: ['python'],
    defaultSeverity: 'high',
    defaultScore: 84,
    cwe: 'CWE-78',
    owasp: 'A03:2021 Injection',
    detect: (ctx) =>
      makeRegexMatches(
        ctx,
        /(?:\bos\.system\s*\(|\bos\.popen\s*\(|\bsubprocess\.(?:run|Popen|call|check_output|check_call)\s*\([^)]*shell\s*=\s*True)/,
        {
          useNoCommentLines: true,
          score: 84,
          severity: 'high',
          impact_ar: 'تنفيذ أوامر نظام التشغيل خارج القصد',
          exploitability: 'high',
          exposure: 'direct',
          exploitScenario: () =>
            'تشغيل أمر عبر shell يسمح باستغلال محارف الفصل الخاصة بالطرفية إذا دخلت بيانات خارجية في نص الأمر.',
          transformAfter: (orig) =>
            orig.includes('os.system')
              ? orig.replace(/os\.system\s*\(([^)]+)\)/, 'subprocess.run(["cmd", $1], shell=False, check=True)')
              : orig.replace(/shell\s*=\s*True/, 'shell=False'),
        }
      ),
    explain: (m) =>
      `السطر ${m.line} ينفّذ أمرًا خارجيًا عبر غلاف النظام (shell)، مما يرفع خطر حقن أوامر النظام.`,
    fix: () =>
      'استخدم subprocess.run() بقائمة معاملات (list) مع shell=False وتحقّق من صحة أي مدخلات قبل تمريرها.',
  },
  {
    id: 'py/unsafe-deserialization',
    title_ar: 'فك تسلسل غير آمن (pickle / marshal / yaml.load)',
    category: 'security',
    kind: 'vulnerability',
    languages: ['python'],
    defaultSeverity: 'critical',
    defaultScore: 86,
    cwe: 'CWE-502',
    owasp: 'A08:2021 Software and Data Integrity Failures',
    detect: (ctx) =>
      makeRegexMatches(
        ctx,
        /\b(pickle\.loads?|marshal\.loads?|yaml\.load)\s*\(/,
        {
          score: 86,
          severity: 'critical',
          impact_ar: 'تنفيذ كود عن بُعد عند فك بيانات غير موثوقة',
          exploitability: 'high',
          exposure: 'indirect',
          symbolFrom: (m) => m[1],
          filter: (orig, m) =>
            !(m[1] === 'yaml.load' && /Loader\s*=\s*(?:yaml\.)?SafeLoader/.test(orig)),
          exploitScenario: (_l, m) =>
            `بيانات مُعدة خصيصًا قد تُشغّل دوال غير متوقعة أثناء معالجتها بواسطة ${m[1]}().`,
          transformAfter: (orig, m) =>
            m[1] === 'yaml.load'
              ? orig.replace(/\byaml\.load\s*\(/, 'yaml.safe_load(')
              : orig.replace(new RegExp(`\\b${m[1]}\\s*\\(`), 'json.loads('),
        }
      ),
    explain: (m) =>
      `يستدعي السطر ${m.line} الدالة ${m.symbol}() القادرة على بناء كائنات وتنفيذ كود من بيانات غير موثوقة.`,
    fix: (m) =>
      m.symbol === 'yaml.load'
        ? 'استبدل yaml.load() بـ yaml.safe_load() أو مرّر Loader=yaml.SafeLoader.'
        : 'استبدل pickle/marshal بتنسيق آمن مثل JSON للبيانات المتبادلة عبر الشبكة أو الملفات غير الموثوقة.',
  },
  {
    id: 'py/weak-hash',
    title_ar: 'استخدام خوارزمية تجزئة ضعيفة (MD5 / SHA1)',
    category: 'security',
    kind: 'vulnerability',
    languages: ['python'],
    defaultSeverity: 'medium',
    defaultScore: 58,
    cwe: 'CWE-328',
    owasp: 'A02:2021 Cryptographic Failures',
    detect: (ctx) =>
      makeRegexMatches(ctx, /\bhashlib\.(md5|sha1)\s*\(/, {
        score: 58,
        severity: 'medium',
        impact_ar: 'ضعف مقاومة التصادم وسهولة كسر كلمات المرور أو التوقيعات',
        exploitability: 'medium',
        exposure: 'local',
        symbolFrom: (m) => m[1].toUpperCase(),
        exploitScenario: (_l, m) =>
          `خوارزمية ${m[1].toUpperCase()} عرضة للتصادم والكسر السريع، لذا لا تصلح لأغراض التشفير أو تخزين كلمات المرور.`,
        transformAfter: (orig, m) =>
          orig.replace(new RegExp(`hashlib\\.${m[1]}`), 'hashlib.sha256'),
      }),
    explain: (m) =>
      `يستخدم السطر ${m.line} خوارزمية ${m.symbol} التي لم تعد آمنة للاستخدامات التشفيرية.`,
    fix: () =>
      'استخدم hashlib.sha256() للتحقق من سلامة الملفات، واستخدم argon2 أو bcrypt أو scrypt لكلمات المرور.',
  },
  {
    id: 'py/insecure-random',
    title_ar: 'استخدام random لأغراض أمنية',
    category: 'security',
    kind: 'vulnerability',
    languages: ['python'],
    defaultSeverity: 'medium',
    defaultScore: 54,
    cwe: 'CWE-338',
    owasp: 'A02:2021 Cryptographic Failures',
    detect: (ctx) =>
      makeRegexMatches(
        ctx,
        /\b(?:token|secret|password|key|otp|nonce|salt|session)\w*\s*=.*\brandom\.(?:random|randint|choice|choices|randrange)\s*\(/i,
        {
          useNoCommentLines: true,
          score: 54,
          severity: 'medium',
          impact_ar: 'إمكانية توقع الرموز أو كلمات المرور المولّدة',
          exploitability: 'medium',
          exposure: 'indirect',
          exploitScenario: () =>
            'مولد random غير تشفيري ويمكن التنبؤ بمخرجاته إذا عُرفت حالته الداخلية، ما يعرض التوكنات للتخمين.',
          transformAfter: () => 'token = secrets.token_urlsafe(32)',
        }
      ),
    explain: (m) =>
      `يولّد السطر ${m.line} قيمة حساسة أمنيًا باستخدام وحدة random القياسية غير المخصصة للتشفير.`,
    fix: () =>
      'استخدم وحدة secrets (مثل secrets.token_urlsafe(32) أو secrets.choice) لأي قيمة أمنية.',
  },
  {
    id: 'py/hardcoded-secret',
    title_ar: 'سر أو مفتاح API مكتوب داخل الكود',
    category: 'security',
    kind: 'vulnerability',
    languages: ['python'],
    defaultSeverity: 'high',
    defaultScore: 78,
    cwe: 'CWE-798',
    owasp: 'A07:2021 Identification and Authentication Failures',
    detect: (ctx) =>
      makeRegexMatches(
        ctx,
        /\b(password|passwd|secret_key|api_key|access_token|private_key)\s*=\s*["']([^"']{8,})["']/i,
        {
          useNoCommentLines: true,
          score: 78,
          severity: 'high',
          confidence: 'medium',
          impact_ar: 'انكشاف بيانات اعتماد أو مفاتيح وصول عند تسرب الكود',
          exploitability: 'medium',
          exposure: 'indirect',
          symbolFrom: (m) => m[1],
          filter: (_o, m) => !/^(?:your_|example|changeme|placeholder|test|dummy)/i.test(m[2]),
          exploitScenario: () =>
            'وجود سر ثابت في الشيفرة المصدرية يتيح لأي شخص يطلع على المستودع استخدامه مباشرة للوصول للخدمات.',
          transformAfter: (orig, m) =>
            orig.replace(/=\s*["'][^"']+["']/, `= os.environ["${m[1].toUpperCase()}"]`),
        }
      ),
    explain: (m) =>
      `المتغير "${m.symbol}" في السطر ${m.line} يحتوي على قيمة نصية ثابتة تبدو كسر أو مفتاح وصول.`,
    fix: () =>
      'انقل القيم السرية إلى متغيرات البيئة (os.environ) أو مدير أسرار خارجي ولا تحفظها في الشيفرة المصدرية.',
  },
  {
    id: 'py/requests-verify-false',
    title_ar: 'تعطيل التحقق من شهادة TLS (verify=False)',
    category: 'security',
    kind: 'vulnerability',
    languages: ['python'],
    defaultSeverity: 'high',
    defaultScore: 72,
    cwe: 'CWE-295',
    owasp: 'A02:2021 Cryptographic Failures',
    detect: (ctx) =>
      makeRegexMatches(ctx, /\brequests\.\w+\s*\([^)]*verify\s*=\s*False/, {
        useNoCommentLines: true,
        score: 72,
        severity: 'high',
        impact_ar: 'التعرض لهجوم رجل في المنتصف (MITM)',
        exploitability: 'medium',
        exposure: 'direct',
        exploitScenario: () =>
          'تعطيل verify=False يقبل أي شهادة مزورة، ما يسمح بالتنصت أو تعديل البيانات أثناء النقل.',
        transformAfter: (orig) => orig.replace(/verify\s*=\s*False/, 'verify=True'),
      }),
    explain: (m) =>
      `السطر ${m.line} يعطّل التحقق من شهادة TLS في طلب requests.`,
    fix: () => 'أبقِ verify=True أو مرّر مسار شهادة موثوقة مخصصة عبر verify="/path/to/ca.pem".',
  },
  {
    id: 'py/flask-debug-true',
    title_ar: 'تشغيل Flask بوضع التصحيح (debug=True)',
    category: 'security',
    kind: 'vulnerability',
    languages: ['python'],
    defaultSeverity: 'high',
    defaultScore: 70,
    cwe: 'CWE-489',
    owasp: 'A05:2021 Security Misconfiguration',
    detect: (ctx) =>
      makeRegexMatches(ctx, /\.run\s*\([^)]*debug\s*=\s*True/, {
        useNoCommentLines: true,
        score: 70,
        severity: 'high',
        impact_ar: 'انكشاف مصحح أخطاء تفاعلي قد يؤدي لتنفيذ كود',
        exploitability: 'high',
        exposure: 'direct',
        exploitScenario: () =>
          'في بيئة الإنتاج يعرض وضع debug تفاصيل الأخطاء الداخلية ومصحح Werkzeug التفاعلي.',
        transformAfter: (orig) => orig.replace(/debug\s*=\s*True/, 'debug=False'),
      }),
    explain: (m) => `السطر ${m.line} يفعّل debug=True داخل استدعاء تشغيل التطبيق.`,
    fix: () => 'عطّل debug في الإنتاج (debug=False) وتحكم فيه عبر متغير بيئة للتطوير المحلي فقط.',
  },
  {
    id: 'py/tempfile-mktemp',
    title_ar: 'إنشاء ملف مؤقت غير آمن (tempfile.mktemp)',
    category: 'security',
    kind: 'vulnerability',
    languages: ['python'],
    defaultSeverity: 'medium',
    defaultScore: 55,
    cwe: 'CWE-377',
    owasp: 'A04:2021 Insecure Design',
    detect: (ctx) =>
      makeRegexMatches(ctx, /\btempfile\.mktemp\s*\(/, {
        score: 55,
        severity: 'medium',
        impact_ar: 'حالة سباق (TOCTOU) واستبدال الملف المؤقت',
        exploitability: 'medium',
        exposure: 'local',
        exploitScenario: () =>
          'تُرجع mktemp اسمًا فقط دون إنشاء الملف ذريًا، مما يسمح بسباق لإنشاء رابط رمزي قبل فتحه.',
        transformAfter: (orig) =>
          orig.replace(/\btempfile\.mktemp\s*\(/, 'tempfile.NamedTemporaryFile(delete=False, '),
      }),
    explain: (m) => `السطر ${m.line} يستخدم tempfile.mktemp() المهملة وغير الآمنة.`,
    fix: () => 'استخدم tempfile.NamedTemporaryFile() أو tempfile.mkstemp() لإنشاء الملف بشكل ذري وآمن.',
  },
  {
    id: 'py/unsafe-archive-extract',
    title_ar: 'فك ضغط أرشيف غير آمن (Zip Slip / Path Traversal)',
    category: 'security',
    kind: 'vulnerability',
    languages: ['python'],
    defaultSeverity: 'high',
    defaultScore: 76,
    cwe: 'CWE-22',
    owasp: 'A01:2021 Broken Access Control',
    detect: (ctx) =>
      makeRegexMatches(ctx, /\b\w+\.extractall\s*\(/, {
        score: 76,
        severity: 'high',
        confidence: 'medium',
        impact_ar: 'الكتابة فوق ملفات خارج المجلد المستهدف',
        exploitability: 'medium',
        exposure: 'indirect',
        exploitScenario: () =>
          'أرشيف يحتوي مسارات مثل ../../ قد يكتب ملفات خارج مجلد الاستخراج عند استخدام extractall() دون تحقق.',
        transformAfter: (orig) =>
          orig.replace(/\.extractall\s*\(([^)]*)\)/, '.extractall($1, filter="data")'),
      }),
    explain: (m) => `السطر ${m.line} يستدعي extractall() دون فحص مسارات الأعضاء داخل الأرشيف.`,
    fix: () =>
      'في Python 3.12+ مرّر filter="data" لـ tarfile، وتحقق يدويًا من أن os.path.realpath للملف المستخرج داخل المجلد الهدف.',
  },
  {
    id: 'py/xxe-xml',
    title_ar: 'معالجة XML قابلة لثغرات XXE',
    category: 'security',
    kind: 'vulnerability',
    languages: ['python'],
    defaultSeverity: 'high',
    defaultScore: 74,
    cwe: 'CWE-611',
    owasp: 'A05:2021 Security Misconfiguration',
    detect: (ctx) =>
      makeRegexMatches(
        ctx,
        /\b(?:xml\.etree\.ElementTree|ET|xml\.dom\.minidom|xml\.sax)\.(?:parse|fromstring|parseString)\s*\(/,
        {
          score: 74,
          severity: 'high',
          confidence: 'medium',
          impact_ar: 'قراءة ملفات محلية أو هجوم حجب خدمة (billion laughs)',
          exploitability: 'medium',
          exposure: 'indirect',
          exploitScenario: () =>
            'محللات XML القياسية قد تكون عرضة لهجمات الكيانات الخارجية أو استهلاك الذاكرة عند معالجة XML غير موثوق.',
          transformAfter: (orig) =>
            orig.replace(
              /\b(?:xml\.etree\.ElementTree|ET|xml\.dom\.minidom|xml\.sax)\./,
              'defusedxml.ElementTree.'
            ),
        }
      ),
    explain: (m) => `السطر ${m.line} يستخدم محلل XML قياسيًا مع بيانات قد تكون غير موثوقة.`,
    fix: () => 'استخدم مكتبة defusedxml كبديل آمن لمكتبات XML القياسية.',
  },
  {
    id: 'py/jinja-autoescape-off',
    title_ar: 'تعطيل الهروب التلقائي في قالب (XSS)',
    category: 'security',
    kind: 'vulnerability',
    languages: ['python'],
    defaultSeverity: 'high',
    defaultScore: 75,
    cwe: 'CWE-79',
    owasp: 'A03:2021 Injection',
    detect: (ctx) =>
      makeRegexMatches(ctx, /\bautoescape\s*=\s*False|\brender_template_string\s*\(/, {
        score: 75,
        severity: 'high',
        impact_ar: 'حقن سكريبتات ضارة عبر الصفحات (XSS)',
        exploitability: 'high',
        exposure: 'direct',
        exploitScenario: () =>
          'تعطيل autoescape أو بناء قالب ديناميكي من مدخلات المستخدم يتيح حقن HTML أو JavaScript.',
        transformAfter: (orig) =>
          orig.includes('autoescape')
            ? orig.replace(/autoescape\s*=\s*False/, 'autoescape=True')
            : orig.replace(/render_template_string\s*\(/, 'render_template("page.html", data='),
      }),
    explain: (m) => `السطر ${m.line} يعطّل الحماية التلقائية ضد XSS أو يبني قالبًا ديناميكيًا كنص.`,
    fix: () => 'فعّل autoescape=True دائمًا وتجنب render_template_string مع مدخلات المستخدم.',
  },
  {
    id: 'py/ssrf-requests',
    title_ar: 'طلب شبكة بمسار غير متحقق منه (SSRF محتمل)',
    category: 'security',
    kind: 'vulnerability',
    languages: ['python'],
    defaultSeverity: 'high',
    defaultScore: 73,
    cwe: 'CWE-918',
    owasp: 'A10:2021 SSRF',
    detect: (ctx) =>
      makeRegexMatches(
        ctx,
        /\b(?:requests\.(?:get|post|put|delete)|urllib\.request\.urlopen)\s*\(\s*([a-zA-Z_]\w*)\b/,
        {
          score: 73,
          severity: 'high',
          confidence: 'medium',
          symbolFrom: (m) => m[1],
          filter: (_o, m, _i) => ctx.parsed.taintedVars.has(m[1]),
          impact_ar: 'إرسال طلبات إلى شبكات أو خدمات داخلية',
          exploitability: 'medium',
          exposure: 'direct',
          exploitScenario: (_l, m) =>
            `المتغير ${m[1]} قادم من مصدر خارجي ويُمرّر مباشرة لدالة طلب HTTP ما يتيح استهداف عناوين داخلية.`,
          transformAfter: (orig) => orig + '  # تحقّق من allowlist للنطاق والبروتوكول أولًا',
        }
      ),
    explain: (m) =>
      `المتغير الملوث "${m.symbol}" في السطر ${m.line} يُمرّر مباشرة إلى طلب HTTP خارجي دون قائمة سماح واضحة.`,
    fix: () => 'تحقّق من البروتوكول (https فقط) والنطاق مقابل قائمة سماح (allowlist) وارفض العناوين الداخلية.',
  },
  {
    id: 'py/path-traversal',
    title_ar: 'اجتياز المسار المحتمل (Path Traversal)',
    category: 'security',
    kind: 'vulnerability',
    languages: ['python'],
    defaultSeverity: 'high',
    defaultScore: 76,
    cwe: 'CWE-22',
    owasp: 'A01:2021 Broken Access Control',
    detect: (ctx) =>
      makeRegexMatches(ctx, /\bopen\s*\(\s*(?:f["'][^"']*\{|\s*([a-zA-Z_]\w*))/, {
        useNoCommentLines: true,
        score: 76,
        severity: 'high',
        confidence: 'medium',
        filter: (_o, m) => {
          if (m[1]) return ctx.parsed.taintedVars.has(m[1]);
          return true;
        },
        impact_ar: 'قراءة أو كتابة ملفات خارج المجلد المسموح',
        exploitability: 'high',
        exposure: 'direct',
        exploitScenario: () =>
          'تمرير مدخل غير منقى إلى open() يسمح باستخدام ../ للوصول إلى ملفات حساسة في النظام.',
        transformAfter: (orig) => orig + '  # تحقق بـ Path.resolve().is_relative_to(BASE_DIR)',
      }),
    explain: (m) =>
      `يُمرّر مسار ديناميكي أو متغير غير موثوق إلى open() في السطر ${m.line} دون تحقق من بقائه داخل المجلد المسموح.`,
    fix: () => 'استخدم pathlib.Path(BASE_DIR, name).resolve() وتحقّق أنه يقع داخل BASE_DIR قبل الفتح.',
  },
  {
    id: 'py/assert-security',
    title_ar: 'استخدام assert للتحقق الأمني أو الصلاحيات',
    category: 'security',
    kind: 'vulnerability',
    languages: ['python'],
    defaultSeverity: 'medium',
    defaultScore: 52,
    cwe: 'CWE-617',
    owasp: 'A04:2021 Insecure Design',
    detect: (ctx) =>
      makeRegexMatches(ctx, /^\s*assert\s+.*(?:auth|admin|role|perm|token|user|login)/i, {
        score: 52,
        severity: 'medium',
        impact_ar: 'تجاوز التحقق الأمني عند تشغيل بايثون بالخيار -O',
        exploitability: 'medium',
        exposure: 'indirect',
        exploitScenario: () =>
          'تُزال تعليمات assert تمامًا عند تشغيل المفسّر بالخيار python -O، ما يعطّل فحص الصلاحيات.',
        transformAfter: (orig) => {
          const cond = orig.replace(/^\s*assert\s+/, '').trim();
          return `if not (${cond}):\n    raise PermissionError("غير مصرح")`;
        },
      }),
    explain: (m) => `السطر ${m.line} يعتمد على assert في شرط أمني/صلاحيات.`,
    fix: () => 'استخدم جملة if صريحة وارفع استثناء PermissionError أو ValueError بدل assert.',
  },

  // ---------- Logic ----------
  {
    id: 'py/mutable-default-arg',
    title_ar: 'معامل افتراضي قابل للتغيير في دالة',
    category: 'logic',
    kind: 'bug',
    languages: ['python'],
    defaultSeverity: 'medium',
    defaultScore: 42,
    detect: (ctx) =>
      makeRegexMatches(
        ctx,
        /^\s*(?:async\s+)?def\s+\w+\s*\([^)]*=\s*(\[\]|\{\}|set\(\))/,
        {
          score: 42,
          severity: 'medium',
          symbolFrom: (m) => m[1],
          impact_ar: 'مشاركة نفس القائمة أو القاموس بين جميع استدعاءات الدالة',
          transformAfter: (orig) =>
            orig.replace(/=\s*(\[\]|\{\}|set\(\))/, '=None'),
        }
      ),
    explain: (m) =>
      `في السطر ${m.line} تم استخدام قيمة افتراضية قابلة للتغيير (${m.symbol}). تُنشأ هذه القيمة مرة واحدة فقط عند تعريف الدالة وتُشارك بين الاستدعاءات.`,
    fix: (m) =>
      `استبدل القيمة الافتراضية ${m.symbol} بـ None ثم أنشئ كائنًا جديدًا داخل جسم الدالة عند الحاجة.`,
  },
  {
    id: 'py/compare-none-eq',
    title_ar: 'مقارنة مع None باستخدام == بدل is',
    category: 'logic',
    kind: 'bug',
    languages: ['python'],
    defaultSeverity: 'info',
    defaultScore: 18,
    detect: (ctx) =>
      makeRegexMatches(ctx, /(==|!=)\s*None\b|\bNone\s*(==|!=)/, {
        score: 18,
        severity: 'info',
        impact_ar: 'سلوك غير متوقع مع الكائنات التي تعيد تعريف __eq__',
        transformAfter: (orig) =>
          orig
            .replace(/==\s*None\b/, 'is None')
            .replace(/!=\s*None\b/, 'is not None')
            .replace(/\bNone\s*==/, 'None is')
            .replace(/\bNone\s*!=/, 'None is not'),
      }),
    explain: (m) => `السطر ${m.line} يقارن مع None باستخدام == أو != بدل is / is not.`,
    fix: () => 'استخدم "is None" أو "is not None" وفق معيار PEP 8.',
  },
  {
    id: 'py/is-literal',
    title_ar: 'مقارنة قيمة حرفية (رقم أو نص) باستخدام is',
    category: 'logic',
    kind: 'bug',
    languages: ['python'],
    defaultSeverity: 'low',
    defaultScore: 30,
    detect: (ctx) =>
      makeRegexMatches(
        ctx,
        /\b(?:is\s+not|is)\s+(?:\d+|["'][^"']*["'])/,
        {
          useNoCommentLines: true,
          score: 30,
          severity: 'low',
          impact_ar: 'نتائج مقارنة خاطئة غير متوقعة في Python',
          transformAfter: (orig) =>
            orig.replace(/\bis\s+not\b/, '!=').replace(/\bis\b/, '=='),
        }
      ),
    explain: (m) =>
      `السطر ${m.line} يستخدم المعامل "is" (مقارنة الهوية في الذاكرة) مع رقم أو نص بدل مقارنة القيمة.`,
    fix: () => 'استخدم "==" أو "!=" لمقارنة القيم الرقمية والنصية.',
  },
  {
    id: 'py/bare-except',
    title_ar: 'استخدام except: العارية (التقاط جميع الاستثناءات)',
    category: 'logic',
    kind: 'bug',
    languages: ['python'],
    defaultSeverity: 'low',
    defaultScore: 28,
    detect: (ctx) =>
      makeRegexMatches(ctx, /^\s*except\s*:/, {
        score: 28,
        severity: 'low',
        impact_ar: 'إخفاء أخطاء حرجة مثل KeyboardInterrupt وSystemExit',
        transformAfter: (orig) => orig.replace(/except\s*:/, 'except Exception as e:'),
      }),
    explain: (m) =>
      `السطر ${m.line} يستخدم except: دون تحديد نوع الاستثناء مما يبتلع أخطاء النظام وإيقاف البرنامج.`,
    fix: () => 'حدّد نوع الاستثناء المتوقع مثل except ValueError أو على الأقل except Exception as e.',
  },
  {
    id: 'py/except-pass',
    title_ar: 'ابتلاع الاستثناء بصمت (except ...: pass)',
    category: 'logic',
    kind: 'bug',
    languages: ['python'],
    defaultSeverity: 'medium',
    defaultScore: 36,
    detect(ctx) {
      const results = [];
      for (let i = 0; i < ctx.parsed.maskedLines.length; i++) {
        const line = ctx.parsed.maskedLines[i].trim();
        if (/^except\b.*:$/.test(line)) {
          const next = ctx.parsed.maskedLines[i + 1]?.trim();
          if (next === 'pass') {
            const orig = ctx.parsed.lines[i];
            results.push({
              line: i + 1,
              column: 1,
              codeLine: orig,
              beforeCode: `${orig}\n${ctx.parsed.lines[i + 1]}`,
              afterCode: `${orig}\n    raise  # أو سجّل الخطأ بوضوح`,
              severityScore: 36,
              severity: 'medium' as const,
              confidence: 'high' as const,
              impact_ar: 'إخفاء الأعطال وصعوبة اكتشاف الأخطاء أثناء التشغيل',
            });
          }
        }
      }
      return results;
    },
    explain: (m) =>
      `كتلة except في السطر ${m.line} تتجاهل الاستثناء بالكامل عبر pass دون تسجيل أو معالجة.`,
    fix: () => 'سجّل الخطأ باستخدام logging.exception() أو تعامل معه صراحة بدل pass.',
  },
  {
    id: 'py/division-by-zero',
    title_ar: 'قسمة مباشرة على صفر',
    category: 'logic',
    kind: 'bug',
    languages: ['python'],
    defaultSeverity: 'medium',
    defaultScore: 38,
    detect: (ctx) =>
      makeRegexMatches(ctx, /(?<![/\\])\/(?!\/|\*)\s*0(?:\.0+)?(?![\d.])/, {
        score: 38,
        severity: 'medium',
        impact_ar: 'توقف التشغيل بخطأ ZeroDivisionError',
        transformAfter: (orig) => `${orig}  # تحقّق من أن المقام != 0 قبل القسمة`,
      }),
    explain: (m) => `السطر ${m.line} يحتوي على عملية قسمة مباشرة على الصفر.`,
    fix: () => 'تحقّق من قيمة المقام قبل تنفيذ القسمة لتجنّب ZeroDivisionError.',
  },
  {
    id: 'py/builtin-shadowing',
    title_ar: 'إعادة تعريف اسم دالة مدمجة في بايثون',
    category: 'quality',
    kind: 'bug',
    languages: ['python'],
    defaultSeverity: 'low',
    defaultScore: 22,
    detect(ctx) {
      const results = [];
      for (const s of ctx.parsed.scope.shadowedNames) {
        if (!s.builtin) continue;
        const orig = ctx.parsed.lines[s.line - 1] ?? '';
        if (!orig.trim()) continue;
        results.push({
          line: s.line,
          column: 1,
          codeLine: orig,
          symbol: s.name,
          beforeCode: orig,
          afterCode: orig.replace(new RegExp(`\\b${s.name}\\b`), `${s.name}_val`),
          severityScore: 22,
          severity: 'low' as const,
          confidence: 'high' as const,
          impact_ar: 'حجب الدالة المدمجة الأصلية داخل النطاق الحالي',
        });
      }
      return results;
    },
    explain: (m) =>
      `في السطر ${m.line} تمت إعادة تعريف الاسم المدمج "${m.symbol}" مما يحجب دالة Python الأصلية.`,
    fix: (m) => `غيّر اسم المتغير أو الدالة إلى اسم وصفي مختلف مثل "${m.symbol}_val".`,
  },

  // ---------- Resource ----------
  {
    id: 'py/open-without-with',
    title_ar: 'فتح ملف عبر open() دون استخدام with',
    category: 'resource',
    kind: 'bug',
    languages: ['python'],
    defaultSeverity: 'low',
    defaultScore: 30,
    detect: (ctx) =>
      makeRegexMatches(ctx, /\bopen\s*\(/, {
        filter: (_o, _m, idx) => !/^\s*with\b/.test(ctx.parsed.maskedLines[idx]),
        score: 30,
        severity: 'low',
        confidence: 'medium',
        impact_ar: 'احتمال تسريب واصف الملف إذا حدث استثناء قبل close()',
        transformAfter: (orig) => {
          const assign = orig.match(/^\s*(\w+)\s*=\s*(open\s*\([^)]+\))/);
          if (assign) return `with ${assign[2]} as ${assign[1]}:`;
          return `with ${orig.trim()} as f:`;
        },
      }),
    explain: (m) => `السطر ${m.line} يفتح ملفًا باستخدام open() دون مدير سياق (with).`,
    fix: () => 'استخدم "with open(...) as f:" لضمان إغلاق الملف تلقائيًا حتى عند حدوث خطأ.',
  },
];
