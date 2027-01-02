"use client";

import {
  CartesianGrid,
  Line,
  LineChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";

export type TrendPoint = {
  date: string;
  count: number;
};

export default function TrendChart({ data }: { data: TrendPoint[] }) {
  return (
    <div className="h-72 w-full" aria-label="Indicator trend over the last 14 days">
      <ResponsiveContainer width="100%" height="100%">
        <LineChart data={data} margin={{ top: 8, right: 12, left: -20, bottom: 0 }}>
          <CartesianGrid stroke="#2a3340" strokeDasharray="3 3" />
          <XAxis dataKey="date" stroke="#9aa7b4" fontSize={11} interval="preserveStartEnd" />
          <YAxis stroke="#9aa7b4" fontSize={12} allowDecimals={false} />
          <Tooltip
            contentStyle={{ background: "#111820", border: "1px solid #2a3340" }}
          />
          <Line
            type="monotone"
            dataKey="count"
            name="New indicators"
            stroke="#38bdf8"
            strokeWidth={2}
            dot={false}
          />
        </LineChart>
      </ResponsiveContainer>
    </div>
  );
}