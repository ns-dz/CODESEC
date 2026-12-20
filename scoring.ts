import { RISK_TIER_LABELS_AR } from './constants';
import type { Finding, RiskScoreBreakdown, RiskTier } from './types';

function scoreToTier(score: number): RiskTier {
  if (score <= 20) return 'safe';
  if (score <= 40) return 'low';
  if (score <= 60) return 'medium';
  if (score <= 80) return 'high';
  return 'critical';
}

/**
 * Transparent weighted project risk score (0–100%):
 * - Security vulnerabilities carry primary weight (up to 85 pts contribution).
 * - Non-security bugs carry capped secondary weight (up to 25 pts contribution).
 * - Syntax errors carry minimal weight (2 pts each, capped at 8 pts) so a simple typo
 *   or missing parenthesis NEVER inflates project risk to 70/100.
 */
export function calculateRiskScore(findings: Finding[]): RiskScoreBreakdown {
  const vulns = findings.filter((f) => f.kind === 'vulnerability');
  const bugs = findings.filter((f) => f.kind === 'bug');
  const syntaxErrors = bugs.filter((f) => f.category === 'syntax');
  const nonSyntaxBugs = bugs.filter((f) => f.category !== 'syntax');

  // Vulnerability contribution: strongest finding anchors + diminishing additions
  let vulnContrib = 0;
  if (vulns.length > 0) {
    const sorted = [...vulns].sort((a, b) => b.score - a.score);
    const maxScore = sorted[0].score;
    const confidenceWeight = (f: Finding) =>
      f.confidence === 'high' ? 1 : f.confidence === 'medium' ? 0.85 : 0.65;
    const weightedMax = maxScore * confidenceWeight(sorted[0]);
    const extra = sorted
      .slice(1)
      .reduce((acc, f) => acc + (f.score / 100) * 6 * confidenceWeight(f), 0);
    vulnContrib = Math.min(100, Math.round(weightedMax * 0.82 + Math.min(22, extra)));
  }

  // Non-syntax bugs: gentle capped contribution (max 25)
  const bugRaw = nonSyntaxBugs.reduce(
    (acc, f) => acc + Math.min(10, f.score * 0.16),
    0
  );
  // Syntax errors: minimal capped contribution (2 pts each, max 8)
  const syntaxRaw = Math.min(8, syntaxErrors.length * 2);
  const bugContrib = Math.min(25, Math.round(bugRaw + syntaxRaw));

  const overallScore = Math.min(100, vulnContrib + bugContrib);
  const tier = scoreToTier(overallScore);

  const formula_ar =
    'المعادلة الموزونة: (مساهمة الثغرات الأمنية = 82% من أعلى ثغرة مرجّحة بدرجة الثقة + إضافات متناقصة حتى 22 نقطة) + (مساهمة الأخطاء البرمجية بحد أقصى 25 نقطة، منها أخطاء الصياغة 2 نقطة لكل خطأ بحد أقصى 8 نقاط). لذا لا تُرفع نسبة الخطورة الإجمالية بسبب خطأ إملائي أو قوس مفقود.';

  const disclaimer_ar =
    'هذه النسبة تقدير آلي استرشادي مبني على قواعد التحليل الساكن في الإصدار 0.1 وليست ضمانًا لأمان المشروع أو خلوه من الثغرات. يُنصح دائمًا بمراجعة بشرية متخصصة.';

  return {
    overallScore,
    tier,
    tierLabel_ar: RISK_TIER_LABELS_AR[tier],
    vulnerabilityScoreContribution: vulnContrib,
    bugScoreContribution: bugContrib,
    vulnerabilityCount: vulns.length,
    bugCount: bugs.length,
    syntaxErrorCount: syntaxErrors.length,
    formula_ar,
    disclaimer_ar,
  };
}
