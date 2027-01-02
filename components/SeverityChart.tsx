"use client";

import {
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";

export type SeverityBucket = {
  range: string;
  count: number;
};

export default function SeverityChart({ data }: { data: SeverityBucket[] }) {
  return (
    <div className="h-72 w-full" aria-label="Indicator severity distribution">
      <ResponsiveContainer width="100%" height="100%">
        <BarChart data={data} margin={{ top: 8, right: 8, left: -20, bottom: 0 }}>
          <CartesianGrid stroke="#2a3340" strokeDasharray="3 3" />
          <XAxis dataKey="range" stroke="#9aa7b4" fontSize={12} />
          <YAxis stroke="#9aa7b4" fontSize={12} allowDecimals={false} />
          <Tooltip
            contentStyle={{ background: "#111820", border: "1px solid #2a3340" }}
          />
          <Bar dataKey="count" name="Indicators" fill="#38bdf8" radius={[4, 4, 0, 0]} />
        </BarChart>
      </ResponsiveContainer>
    </div>
  );
}