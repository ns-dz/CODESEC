import type {
  FindingCategory,
  RiskTier,
  SeverityLevel,
  SupportedLanguage,
} from './types';

export const MAX_UPLOAD_BYTES = 15 * 1024 * 1024; // 15 MB
export const MAX_FILES_IN_ZIP = 250;
export const MAX_LINES_PER_FILE = 50000;

export const SKIP_ZIP_DIRS: readonly string[] = [
  'node_modules/',
  '.git/',
  '__pycache__/',
  '.venv/',
  'venv/',
  'dist/',
  'build/',
  '.next/',
  'coverage/',
];

export const BINARY_EXTENSIONS: readonly string[] = [
  '.png', '.jpg', '.jpeg', '.gif', '.webp', '.svg', '.ico', '.bmp',
  '.pdf', '.zip', '.tar', '.gz', '.7z', '.rar',
  '.woff', '.woff2', '.ttf', '.eot', '.otf',
  '.mp3', '.mp4', '.wav', '.avi', '.mov', '.webm',
  '.exe', '.dll', '.so', '.dylib', '.bin', '.o', '.obj', '.a', '.lib',
  '.pyc', '.pyo', '.class', '.jar', '.wasm', '.lock',
];

export const SUPPORTED_LANGUAGES: SupportedLanguage[] = [
  'python',
  'javascript',
  'c',
  'cpp',
];

export const LANGUAGE_LABELS: Record<SupportedLanguage, string> = {
  python: 'Python',
  javascript: 'JavaScript',
  c: 'C',
  cpp: 'C++',
};

export const LANGUAGE_LABELS_AR: Record<SupportedLanguage, string> = {
  python: 'بايثون (Python)',
  javascript: 'جافاسكريبت (JavaScript)',
  c: 'سي (C)',
  cpp: 'سي بلس بلس (C++)',
};

export const LANGUAGE_EXTENSIONS: Record<SupportedLanguage, string[]> = {
  python: ['.py', '.pyw'],
  javascript: ['.js', '.mjs', '.cjs', '.jsx'],
  c: ['.c', '.h'],
  cpp: ['.cpp', '.cc', '.cxx', '.hpp', '.hh', '.hxx'],
};

export const UNSUPPORTED_EXTENSIONS: Record<string, string> = {
  '.ts': 'TypeScript',
  '.tsx': 'TypeScript (TSX)',
  '.php': 'PHP',
  '.java': 'Java',
  '.cs': 'C#',
  '.go': 'Go',
  '.rs': 'Rust',
  '.rb': 'Ruby',
  '.swift': 'Swift',
  '.kt': 'Kotlin',
  '.sql': 'SQL',
  '.sh': 'Shell',
  '.bash': 'Bash',
  '.ps1': 'PowerShell',
  '.html': 'HTML',
  '.htm': 'HTML',
  '.css': 'CSS',
  '.json': 'JSON',
  '.xml': 'XML',
  '.yaml': 'YAML',
  '.yml': 'YAML',
};

export const SEVERITY_LABELS_AR: Record<SeverityLevel, string> = {
  critical: 'حرجة',
  high: 'عالية',
  medium: 'متوسطة',
  low: 'منخفضة',
  info: 'معلوماتية',
};

export const CATEGORY_LABELS_AR: Record<FindingCategory, string> = {
  syntax: 'صياغة',
  logic: 'منطق وأسماء',
  resource: 'موارد وذاكرة',
  security: 'أمان',
  performance: 'أداء',
  quality: 'جودة الكود',
};

export const CONFIDENCE_LABELS_AR = {
  high: 'عالية',
  medium: 'متوسطة',
  low: 'منخفضة',
} as const;

export const RISK_TIER_LABELS_AR: Record<RiskTier, string> = {
  safe: 'آمن نسبيًا',
  low: 'منخفض',
  medium: 'متوسط',
  high: 'عالٍ',
  critical: 'حرج',
};

export const RISK_TIER_COLORS: Record<RiskTier, string> = {
  safe: '#16a34a',
  low: '#2563eb',
  medium: '#d97706',
  high: '#ea580c',
  critical: '#dc2626',
};

export const UNSUPPORTED_MESSAGE_AR = 'اللغة غير مدعومة في الإصدار 0.1';
