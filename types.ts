export const CODSEC_VERSION = '0.1';

export type SupportedLanguage = 'python' | 'javascript' | 'c' | 'cpp';

export type LanguageSelection = SupportedLanguage | 'auto';

export type FindingCategory =
  | 'syntax'
  | 'logic'
  | 'resource'
  | 'security'
  | 'performance'
  | 'quality';

export type FindingKind = 'bug' | 'vulnerability';

export type SeverityLevel = 'critical' | 'high' | 'medium' | 'low' | 'info';

export type ConfidenceLevel = 'high' | 'medium' | 'low';

export type RiskTier = 'safe' | 'low' | 'medium' | 'high' | 'critical';

export type ScanStatus = 'open' | 'ignored' | 'fixed';

export interface FileInput {
  id: string;
  name: string;
  content: string;
  manualLanguage?: LanguageSelection;
}

export interface SyntaxIssue {
  line: number;
  column: number;
  message_ar: string;
  rawMessage: string;
  subType:
    | 'unclosed_paren'
    | 'unclosed_bracket'
    | 'unclosed_brace'
    | 'unclosed_quote'
    | 'missing_colon'
    | 'missing_semicolon'
    | 'indentation'
    | 'tab_error'
    | 'unexpected_token'
    | 'reserved_word'
    | 'general';
  expectedChar?: string;
  codeLine: string;
  suggestedAfter?: string;
}

export interface ParsedScopeInfo {
  definedNames: Set<string>;
  usedNames: Map<string, number[]>; // name -> lines
  calledNames: Array<{ name: string; line: number; col: number }>;
  importedNames: Array<{ name: string; line: number; rawLine: string }>;
  assignedVars: Array<{ name: string; line: number; isConst?: boolean; isLet?: boolean; isVar?: boolean }>;
  shadowedNames: Array<{ name: string; line: number; builtin?: boolean }>;
  undeclaredNames: Array<{ name: string; line: number; col: number }>;
}

export interface ParsedFileInfo {
  language: SupportedLanguage;
  lines: string[];
  /** Code with comments and string contents masked by spaces, preserving newlines & indices */
  maskedCode: string;
  maskedLines: string[];
  /** Code with comments masked by spaces but strings intact */
  noCommentCode: string;
  noCommentLines: string[];
  syntaxOk: boolean;
  limitedAccuracy: boolean;
  syntaxIssues: SyntaxIssue[];
  ast?: unknown;
  scope: ParsedScopeInfo;
  taintedVars: Set<string>;
  /** Parser name used for diagnostics */
  parserUsed: string;
}

export interface RuleContext {
  file: FileInput;
  language: SupportedLanguage;
  parsed: ParsedFileInfo;
}

export interface RuleMatch {
  line: number;
  column?: number;
  codeLine: string;
  symbol?: string;
  suggestedSymbol?: string;
  detail?: string;
  beforeCode: string;
  afterCode: string;
  severityScore: number;
  severity: SeverityLevel;
  confidence: ConfidenceLevel;
  /** Strictly for security vulnerabilities */
  exploitability?: 'high' | 'medium' | 'low';
  exposure?: 'direct' | 'indirect' | 'local';
  exploitScenario_ar?: string;
  impact_ar: string;
  /** Optional concept tokens checked by validation gate */
  meta?: Record<string, string | number | boolean>;
}

export interface RuleDefinition {
  id: string;
  title_ar: string;
  category: FindingCategory;
  kind: FindingKind;
  languages: SupportedLanguage[];
  defaultSeverity: SeverityLevel;
  defaultScore: number;
  cwe?: string;
  owasp?: string;
  references?: string[];
  detect(ctx: RuleContext): RuleMatch[];
  explain(match: RuleMatch, ctx: RuleContext): string;
  fix(match: RuleMatch, ctx: RuleContext): string;
}

export interface Finding {
  id: string;
  ruleId: string;
  title_ar: string;
  category: FindingCategory;
  kind: FindingKind;
  language: SupportedLanguage;
  fileName: string;
  fileId: string;
  line: number;
  column: number;
  codeLine: string;
  beforeCode: string;
  afterCode: string;
  fixLanguage: SupportedLanguage;
  explanation_ar: string;
  fixInstructions_ar: string;
  impact_ar: string;
  severity: SeverityLevel;
  score: number;
  confidence: ConfidenceLevel;
  /** Present ONLY when kind === 'vulnerability' */
  cwe?: string;
  owasp?: string;
  exploitability?: 'high' | 'medium' | 'low';
  exposure?: 'direct' | 'indirect' | 'local';
  exploitScenario_ar?: string;
  references?: string[];
  status: ScanStatus;
  aiEnhanced?: boolean;
  limitedAccuracy?: boolean;
}

export interface ValidationDrop {
  ruleId: string;
  fileName: string;
  line: number;
  reason: string;
}

export interface LanguageDetectionResult {
  detected: SupportedLanguage | null;
  unsupportedLabel?: string;
  source: 'manual' | 'extension' | 'content' | 'unknown';
  message_ar?: string;
}

export interface RiskScoreBreakdown {
  overallScore: number;
  tier: RiskTier;
  tierLabel_ar: string;
  vulnerabilityScoreContribution: number;
  bugScoreContribution: number;
  vulnerabilityCount: number;
  bugCount: number;
  syntaxErrorCount: number;
  formula_ar: string;
  disclaimer_ar: string;
}

export interface FileScanSummary {
  fileId: string;
  fileName: string;
  language: SupportedLanguage | null;
  unsupportedMessage_ar?: string;
  lineCount: number;
  syntaxOk: boolean;
  limitedAccuracy: boolean;
  parserUsed?: string;
  findingsCount: number;
  vulnerabilitiesCount: number;
  bugsCount: number;
}

export interface ScanReport {
  id: string;
  name: string;
  version: string;
  createdAt: string;
  durationMs: number;
  totalFiles: number;
  totalLines: number;
  languagesDetected: SupportedLanguage[];
  unsupportedFiles: Array<{ fileName: string; message_ar: string }>;
  fileSummaries: FileScanSummary[];
  findings: Finding[];
  validationDrops: ValidationDrop[];
  risk: RiskScoreBreakdown;
  countsBySeverity: Record<SeverityLevel, number>;
  countsByCategory: Record<FindingCategory, number>;
  countsByKind: Record<FindingKind, number>;
  recommendations_ar: string[];
  sources: Array<{ fileId: string; fileName: string; content: string; language: SupportedLanguage | null }>;
}

export interface ScanProgressMessage {
  stage: string;
  percent: number;
}
