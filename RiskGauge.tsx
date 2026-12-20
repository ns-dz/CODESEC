import { RISK_TIER_COLORS } from '../engine/constants';
import type { RiskScoreBreakdown } from '../engine/types';

interface RiskGaugeProps {
  risk: RiskScoreBreakdown;
}

export function RiskGauge({ risk }: RiskGaugeProps) {
  const color = RISK_TIER_COLORS[risk.tier];
  const radius = 64;
  const stroke = 12;
  const circ = 2 * Math.PI * radius;
  const clamped = Math.max(0, Math.min(100, risk.overallScore));
  const offset = circ - (clamped / 100) * circ;

  return (
    <div className="flex flex-col items-center justify-center">
      <div className="relative w-40 h-40">
        <svg viewBox="0 0 160 160" className="w-full h-full -rotate-90" aria-hidden="true">
          <circle
            cx="80"
            cy="80"
            r={radius}
            fill="none"
            stroke="currentColor"
            className="text-slate-200 dark:text-slate-800"
            strokeWidth={stroke}
          />
          <circle
            cx="80"
            cy="80"
            r={radius}
            fill="none"
            stroke={color}
            strokeWidth={stroke}
            strokeLinecap="round"
            strokeDasharray={circ}
            strokeDashoffset={offset}
            className="transition-all duration-500"
          />
        </svg>
        <div className="absolute inset-0 flex flex-col items-center justify-center text-center">
          <span
            className="text-3xl font-bold tabular-nums leading-none"
            style={{ color }}
          >
            {clamped}%
          </span>
          <span className="mt-1.5 text-xs font-semibold text-slate-600 dark:text-slate-300">
            {risk.tierLabel_ar}
          </span>
        </div>
      </div>
    </div>
  );
}
