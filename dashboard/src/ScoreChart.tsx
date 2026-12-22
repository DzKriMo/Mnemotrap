import {
  CartesianGrid,
  Line,
  LineChart,
  ResponsiveContainer,
  Tooltip,
  type TooltipContentProps,
  XAxis,
  YAxis,
} from "recharts";
import type { Action } from "./api";

export function ScoreChart({ actions }: { actions: Action[] }) {
  const scored = actions.filter((action) => action.score !== null);
  return (
    <ResponsiveContainer width="100%" height={240}>
      <LineChart data={scored} margin={{ top: 8, right: 12, bottom: 20, left: 0 }}>
        <CartesianGrid vertical={false} stroke="var(--grid)" />
        <XAxis
          dataKey="sequence"
          type="number"
          domain={["dataMin", "dataMax"]}
          allowDecimals={false}
          tick={{ fill: "var(--text-secondary)", fontSize: 12 }}
          stroke="var(--axis)"
          label={{ value: "Action", position: "bottom", fill: "var(--text-secondary)", fontSize: 12 }}
        />
        <YAxis
          domain={[0, 1]}
          ticks={[0, 0.25, 0.5, 0.75, 1]}
          width={40}
          tick={{ fill: "var(--text-secondary)", fontSize: 12 }}
          axisLine={false}
          tickLine={false}
        />
        <Tooltip content={ScoreTooltip} cursor={{ stroke: "var(--axis)" }} />
        <Line
          dataKey="score"
          stroke="var(--series)"
          strokeWidth={2}
          dot={scored.length === 1}
          activeDot={{ r: 4, stroke: "var(--surface)", strokeWidth: 2 }}
          isAnimationActive={false}
        />
      </LineChart>
    </ResponsiveContainer>
  );
}

function ScoreTooltip({ active, payload }: TooltipContentProps) {
  const action = payload?.[0]?.payload as Action | undefined;
  if (!active || !action) return null;
  return (
    <div className="tooltip">
      <strong>{action.score?.toFixed(3)}</strong> after action {action.sequence}
      <br />
      {action.verb} {action.target}: {action.status}
    </div>
  );
}
