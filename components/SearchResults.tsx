"use client";

import { useEffect, useState } from "react";
import { useSearchParams } from "next/navigation";
import { ApiError, apiFetch } from "@/lib/api";

type Indicator = {
  id: string;
  value: string;
  type: string;
  severity_score: number;
  confidence: number;
  tlp: string;
  status: string;
  first_seen: string;
  last_seen: string;
  expires_at: string | null;
};

type IndicatorPage = {
  items: Indicator[];
  total: number;
  page: number;
  page_size: number;
};

type Outcome = { q: string; data: IndicatorPage | null; error: string | null };

export default function SearchResults() {
  const q = (useSearchParams().get("q") ?? "").trim();
  const [outcome, setOutcome] = useState<Outcome | null>(null);

  useEffect(() => {
    if (!q) return;
    let active = true;
    apiFetch<IndicatorPage>(
      `/api/v1/indicators?q=${encodeURIComponent(q)}&page_size=25`,
    )
      .then((data) => {
        if (active) setOutcome({ q, data, error: null });
      })
      .catch((err) => {
        if (active) {
          setOutcome({
            q,
            data: null,
            error: err instanceof ApiError ? err.message : "Search failed",
          });
        }
      });
    return () => {
      active = false;
    };
  }, [q]);

  if (!q) {
    return (
      <p className="text-sm text-foreground/70">
        Enter a search term in the box above.
      </p>
    );
  }
  if (!outcome || outcome.q !== q) {
    return <p className="text-sm text-foreground/70">Searching...</p>;
  }
  if (outcome.error) {
    return (
      <p role="alert" className="text-sm text-red-400">
        {outcome.error}
      </p>
    );
  }
  const data = outcome.data;
  if (!data) return null;
  if (data.items.length === 0) {
    return <p className="text-sm text-foreground/70">No indicators found.</p>;
  }

  return (
    <div className="space-y-3">
      <p className="text-sm text-foreground/70">
        Showing {data.items.length} of {data.total} results
      </p>
      <div className="overflow-x-auto rounded-lg border border-border">
        <table className="w-full text-left text-sm">
          <thead className="bg-panel text-foreground/70">
            <tr>
              <th className="px-3 py-2">Value</th>
              <th className="px-3 py-2">Type</th>
              <th className="px-3 py-2">Severity</th>
              <th className="px-3 py-2">Confidence</th>
              <th className="px-3 py-2">TLP</th>
              <th className="px-3 py-2">Status</th>
              <th className="px-3 py-2">Last seen</th>
            </tr>
          </thead>
          <tbody>
            {data.items.map((item) => (
              <tr key={item.id} className="border-t border-border">
                <td className="px-3 py-2 font-mono break-all">{item.value}</td>
                <td className="px-3 py-2">{item.type}</td>
                <td className="px-3 py-2">{item.severity_score}</td>
                <td className="px-3 py-2">{item.confidence}</td>
                <td className="px-3 py-2">{item.tlp}</td>
                <td className="px-3 py-2">{item.status}</td>
                <td className="px-3 py-2">
                  {new Date(item.last_seen).toLocaleString()}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}