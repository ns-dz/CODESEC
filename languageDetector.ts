import {
  LANGUAGE_EXTENSIONS,
  UNSUPPORTED_EXTENSIONS,
  UNSUPPORTED_MESSAGE_AR,
} from './constants';
import type {
  LanguageDetectionResult,
  LanguageSelection,
  SupportedLanguage,
} from './types';

function getExtension(fileName: string): string {
  const idx = fileName.lastIndexOf('.');
  if (idx === -1) return '';
  return fileName.slice(idx).toLowerCase();
}

function detectByContent(code: string): LanguageDetectionResult {
  const trimmed = code.trim();
  if (!trimmed) {
    return {
      detected: null,
      source: 'unknown',
      message_ar: 'الملف فارغ ولا يحتوي على كود للفحص.',
    };
  }

  // Check clearly unsupported languages first to prevent misclassifying them
  if (/^\s*<\?php\b/i.test(trimmed)) {
    return {
      detected: null,
      unsupportedLabel: 'PHP',
      source: 'content',
      message_ar: `${UNSUPPORTED_MESSAGE_AR} (تم الكشف عن: PHP). اللغات المدعومة: Python، JavaScript، C++، C.`,
    };
  }
  if (
    /^\s*(?:<!doctype\s+html|<html\b|<head\b|<body\b|<div\b|<script\b)/i.test(
      trimmed
    )
  ) {
    return {
      detected: null,
      unsupportedLabel: 'HTML',
      source: 'content',
      message_ar: `${UNSUPPORTED_MESSAGE_AR} (تم الكشف عن: HTML). اللغات المدعومة: Python، JavaScript، C++، C.`,
    };
  }
  if (
    /\bpackage\s+main\b/.test(trimmed) &&
    /\bfunc\s+\w+\s*\(/.test(trimmed)
  ) {
    return {
      detected: null,
      unsupportedLabel: 'Go',
      source: 'content',
      message_ar: `${UNSUPPORTED_MESSAGE_AR} (تم الكشف عن: Go). اللغات المدعومة: Python، JavaScript، C++، C.`,
    };
  }
  if (
    /\bpublic\s+class\s+\w+/.test(trimmed) &&
    /\bSystem\.out\.println\b|\bpublic\s+static\s+void\s+main\b/.test(trimmed)
  ) {
    return {
      detected: null,
      unsupportedLabel: 'Java',
      source: 'content',
      message_ar: `${UNSUPPORTED_MESSAGE_AR} (تم الكشف عن: Java). اللغات المدعومة: Python، JavaScript، C++، C.`,
    };
  }
  if (
    /\busing\s+System\b|\bConsole\.WriteLine\b|\bnamespace\s+\w+\s*\{[\s\S]*\bstatic\s+void\s+Main\b/.test(
      trimmed
    )
  ) {
    return {
      detected: null,
      unsupportedLabel: 'C#',
      source: 'content',
      message_ar: `${UNSUPPORTED_MESSAGE_AR} (تم الكشف عن: C#). اللغات المدعومة: Python، JavaScript، C++، C.`,
    };
  }
  if (
    /^\s*(?:SELECT|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM|CREATE\s+TABLE|DROP\s+TABLE)\b/i.test(
      trimmed
    )
  ) {
    return {
      detected: null,
      unsupportedLabel: 'SQL',
      source: 'content',
      message_ar: `${UNSUPPORTED_MESSAGE_AR} (تم الكشف عن: SQL). اللغات المدعومة: Python، JavaScript، C++، C.`,
    };
  }
  if (/^\s*#!\s*\/(?:usr\/)?bin\/(?:env\s+)?(?:bash|sh|zsh)\b/.test(trimmed)) {
    return {
      detected: null,
      unsupportedLabel: 'Shell',
      source: 'content',
      message_ar: `${UNSUPPORTED_MESSAGE_AR} (تم الكشف عن: Shell). اللغات المدعومة: Python، JavaScript، C++، C.`,
    };
  }

  // Score supported languages
  const scores: Record<SupportedLanguage, number> = {
    python: 0,
    javascript: 0,
    c: 0,
    cpp: 0,
  };

  // Python signals
  if (/^\s*#!\s*\/.*python/i.test(trimmed)) scores.python += 8;
  if (/^\s*(?:async\s+)?def\s+[a-zA-Z_]\w*\s*\(/m.test(trimmed)) scores.python += 4;
  if (/^\s*class\s+[a-zA-Z_]\w*(\([^)]*\))?\s*:/m.test(trimmed)) scores.python += 4;
  if (/^\s*(?:from\s+[\w.]+\s+import|import\s+[\w.]+)/m.test(trimmed)) scores.python += 4;
  if (/^\s*(?:if|elif|else|for|while|with|try|except|finally)\b.*:/m.test(trimmed)) scores.python += 3;
  if (/\b(?:printo?|input|len|range|enumerate|isinstance)\s*\(/.test(trimmed) && !/;\s*$/m.test(trimmed)) scores.python += 3;
  if (/\b(?:True|False|None|self\.|__init__|__name__)\b/.test(trimmed)) scores.python += 3;
  if (/^\s*#(?!!\/)/m.test(trimmed) && !/^\s*#\s*(?:include|define|pragma|ifdef|ifndef|endif)\b/m.test(trimmed)) scores.python += 1;
  if (/\b(?:yaml\.load|pickle\.loads?|subprocess\.|os\.system|hashlib\.|requests\.|sqlite3\.)\b/.test(trimmed)) scores.python += 3;

  // JavaScript signals
  if (/\b(?:const|let|var)\s+[a-zA-Z_$][\w$]*\s*=/.test(trimmed)) scores.javascript += 3;
  if (/\bfunction\s*[a-zA-Z_$]*\s*\(/.test(trimmed)) scores.javascript += 3;
  if (/=>/.test(trimmed)) scores.javascript += 3;
  if (/\bconsole\.(?:log|error|warn|info)\s*\(/.test(trimmed)) scores.javascript += 4;
  if (/\b(?:document\.|window\.|localStorage\.|sessionStorage\.|module\.exports|require\s*\(|export\s+(?:default|const|function|class)|fetch\s*\(|JSON\.parse|setTimeout|setInterval|eval\s*\()/.test(trimmed)) scores.javascript += 4;
  if (/===|!==/.test(trimmed)) scores.javascript += 3;
  if (/\b(?:async\s+function|await\s+|new\s+Promise|dangerouslySetInnerHTML|innerHTML|outerHTML|child_process)\b/.test(trimmed)) scores.javascript += 3;
  if (/\bif\s*\([^)]+\)\s*\{/.test(trimmed) && !/\b(?:int|char|void|float|double|std::)\b/.test(trimmed)) scores.javascript += 2;

  // C++ signals
  if (/#include\s*<(?:iostream|vector|string|map|unordered_map|memory|algorithm|fstream|sstream|thread|mutex|stdexcept)>/.test(trimmed)) scores.cpp += 6;
  if (/\bstd::/.test(trimmed)) scores.cpp += 5;
  if (/\busing\s+namespace\s+std\b/.test(trimmed)) scores.cpp += 5;
  if (/\b(?:cout|cin|cerr)\s*(?:<<|>>)/.test(trimmed)) scores.cpp += 5;
  if (/\b(?:template\s*<|nullptr|virtual\s+|dynamic_cast|reinterpret_cast|static_cast|unique_ptr|shared_ptr|make_unique|make_shared|new\s+\w+|delete\s*\[?\])/.test(trimmed)) scores.cpp += 4;
  if (/\bclass\s+\w+\s*(?::\s*(?:public|private|protected)\s+\w+)?\s*\{/.test(trimmed)) scores.cpp += 3;

  // C signals
  if (/#include\s*<(?:stdio\.h|stdlib\.h|string\.h|unistd\.h|fcntl\.h|stdint\.h|stdbool\.h|math\.h)>/.test(trimmed)) scores.c += 6;
  if (/\bint\s+main\s*\([^)]*\)\s*\{/.test(trimmed)) scores.c += 4;
  if (/\b(?:printf|scanf|fprintf|sprintf|snprintf|fgets|fopen|fclose|malloc|calloc|realloc|free|strcpy|strncpy|strcat|memcpy|gets|popen)\s*\(/.test(trimmed)) scores.c += 4;
  if (/\b(?:struct\s+\w+\s*\{|typedef\s+struct|sizeof\s*\()/.test(trimmed)) scores.c += 2;
  if (/\b(?:FILE\s*\*|char\s+\w+\s*\[|NULL\b)/.test(trimmed)) scores.c += 2;

  // If C++ has strong indicators, prefer C++ over C
  if (scores.cpp >= 4) {
    scores.cpp += scores.c * 0.25;
  }

  // Slight tiebreaker for TypeScript-specific annotations if no JS-only keywords
  if (
    /:\s*(?:string|number|boolean|any|unknown|void)\b/.test(trimmed) &&
    /\binterface\s+\w+\s*\{/.test(trimmed)
  ) {
    return {
      detected: null,
      unsupportedLabel: 'TypeScript',
      source: 'content',
      message_ar: `${UNSUPPORTED_MESSAGE_AR} (تم الكشف عن: TypeScript). اللغات المدعومة: Python، JavaScript، C++، C.`,
    };
  }

  let bestLang: SupportedLanguage | null = null;
  let bestScore = 0;
  for (const lang of ['python', 'javascript', 'cpp', 'c'] as SupportedLanguage[]) {
    if (scores[lang] > bestScore) {
      bestScore = scores[lang];
      bestLang = lang;
    }
  }

  if (!bestLang || bestScore === 0) {
    return {
      detected: null,
      source: 'unknown',
      message_ar:
        'تعذر تحديد اللغة تلقائيًا. اختر لغة يدويًا من القائمة (Python، JavaScript، C++، C).',
    };
  }

  return { detected: bestLang, source: 'content' };
}

export function detectLanguage(
  fileName: string,
  content: string,
  manualLanguage?: LanguageSelection
): LanguageDetectionResult {
  if (manualLanguage && manualLanguage !== 'auto') {
    return { detected: manualLanguage, source: 'manual' };
  }

  const ext = getExtension(fileName);
  if (ext) {
    if (UNSUPPORTED_EXTENSIONS[ext]) {
      const label = UNSUPPORTED_EXTENSIONS[ext];
      return {
        detected: null,
        unsupportedLabel: label,
        source: 'extension',
        message_ar: `${UNSUPPORTED_MESSAGE_AR} (امتداد الملف ${ext} يخص لغة ${label}). اللغات المدعومة حاليًا: Python، JavaScript، C++، C.`,
      };
    }

    for (const [lang, exts] of Object.entries(LANGUAGE_EXTENSIONS) as Array<
      [SupportedLanguage, string[]]
    >) {
      if (exts.includes(ext)) {
        return { detected: lang, source: 'extension' };
      }
    }
  }

  return detectByContent(content);
}
