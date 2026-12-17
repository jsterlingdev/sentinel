// Small dependency-free SVG charts. They plot exactly the numbers they are given.

export function HourlyBars({ values, endTime }: { values: number[]; endTime: Date }) {
  const width = 600;
  const height = 120;
  const pad = { top: 8, right: 4, bottom: 18, left: 28 };
  const max = Math.max(1, ...values);
  const innerW = width - pad.left - pad.right;
  const innerH = height - pad.top - pad.bottom;
  const barW = innerW / Math.max(values.length, 1);
  const ticks = [0, Math.ceil(max / 2), max];
  return (
    <svg viewBox={`0 0 ${width} ${height}`} className="h-32 w-full" role="img" aria-label="Alerts per hour, last 24 hours">
      {ticks.map((t) => {
        const y = pad.top + innerH - (t / max) * innerH;
        return (
          <g key={t}>
            <line x1={pad.left} x2={width - pad.right} y1={y} y2={y} stroke="#1e293b" />
            <text x={pad.left - 4} y={y + 3} textAnchor="end" fontSize="9" fill="#64748b">
              {t}
            </text>
          </g>
        );
      })}
      {values.map((v, i) => {
        const h = (v / max) * innerH;
        const hour = new Date(endTime.getTime() - (values.length - i) * 3600_000);
        return (
          <g key={i}>
            <rect
              x={pad.left + i * barW + 1}
              y={pad.top + innerH - h}
              width={Math.max(barW - 2, 1)}
              height={h}
              fill={v ? "#0ea5e9" : "transparent"}
            >
              <title>{`${hour.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}: ${v} alert(s)`}</title>
            </rect>
            {i % 6 === 0 && (
              <text x={pad.left + i * barW} y={height - 4} fontSize="9" fill="#64748b">
                {hour.toLocaleTimeString([], { hour: "2-digit" })}
              </text>
            )}
          </g>
        );
      })}
    </svg>
  );
}

export interface Series {
  label: string;
  color: string;
  values: (number | null)[];
}

export function LineChart({ series, labels, max = 100 }: { series: Series[]; labels: string[]; max?: number }) {
  const width = 600;
  const height = 150;
  const pad = { top: 8, right: 8, bottom: 18, left: 28 };
  const innerW = width - pad.left - pad.right;
  const innerH = height - pad.top - pad.bottom;
  const n = Math.max(labels.length, 2);
  const x = (i: number) => pad.left + (i / (n - 1)) * innerW;
  const y = (v: number) => pad.top + innerH - (Math.min(v, max) / max) * innerH;
  return (
    <div>
      <svg viewBox={`0 0 ${width} ${height}`} className="h-40 w-full" role="img" aria-label="Resource usage">
        {[0, 50, 100].map((t) => (
          <g key={t}>
            <line x1={pad.left} x2={width - pad.right} y1={y(t)} y2={y(t)} stroke="#1e293b" />
            <text x={pad.left - 4} y={y(t) + 3} textAnchor="end" fontSize="9" fill="#64748b">
              {t}%
            </text>
          </g>
        ))}
        {series.map((s) => {
          const points = s.values
            .map((v, i) => (v === null ? null : `${x(i).toFixed(1)},${y(v).toFixed(1)}`))
            .filter(Boolean)
            .join(" ");
          return <polyline key={s.label} points={points} fill="none" stroke={s.color} strokeWidth="1.5" />;
        })}
        {labels.length > 1 &&
          [0, Math.floor((labels.length - 1) / 2), labels.length - 1].map((i) => (
            <text key={i} x={x(i)} y={height - 4} fontSize="9" fill="#64748b" textAnchor="middle">
              {labels[i]}
            </text>
          ))}
      </svg>
      <div className="flex gap-4 text-[11px] text-slate-400">
        {series.map((s) => (
          <span key={s.label} className="flex items-center gap-1">
            <span className="inline-block h-0.5 w-3" style={{ background: s.color }} />
            {s.label}
          </span>
        ))}
      </div>
    </div>
  );
}

export function UsageBar({ value }: { value: number | null | undefined }) {
  if (value === null || value === undefined) return <span className="text-slate-600">—</span>;
  const color = value >= 90 ? "bg-red-500" : value >= 75 ? "bg-amber-400" : "bg-sky-500";
  return (
    <span className="flex items-center gap-1.5" title={`${value.toFixed(1)}%`}>
      <span className="h-1.5 w-12 overflow-hidden rounded-sm bg-slate-800">
        <span className={`block h-full ${color}`} style={{ width: `${Math.min(value, 100)}%` }} />
      </span>
      <span className="w-8 text-right tabular-nums">{value.toFixed(0)}%</span>
    </span>
  );
}
