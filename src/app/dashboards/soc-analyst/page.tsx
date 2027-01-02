"use client";

import { useEffect, useState } from "react";
import Link from "next/link";
import AppShell from "@/components/AppShell";
import { listIndicators, type IndicatorSummary } from "@/lib/api";

export default function Page() {
  const [total, setTotal] = useState(0);
  const [active, setActive] = useState(0);
  const [critical, setCritical] = useState(0);
  const [recent, setRecent] = useState<IndicatorSummary[]>([]);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    let mounted = true;

    async function load() {
      try {
        const [all, activePage, criticalPage] = await Promise.all([
          listIndicators({ page_size: 1 }),
          listIndicators({ page_size: 1, status: "active" }),
          listIndicators({ page_size: 5, min_severity: 80 }),
        ]);
        if (!mounted) return;
        setTotal(all.total);
        setActive(activePage.total);
        setCritical(criticalPage.total);
        setRecent(criticalPage.items);
      } catch {
        if (mounted) setError("Could not load indicator data.");
      } finally {
        if (mounted) setLoading(false);
      }
    }

    load();
    return () => {
      mounted = false;
    };
  }, []);

  const cards = [
    { label: "Total indicators", value: total },
    { label: "Active indicators", value: active },
    { label: "High severity (80+)", value: critical },
  ];

  return (
    <AppShell>
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-semibold">SOC Analyst Dashboard</h1>
          <p className="mt-1 text-sm text-foreground/70">
            Current indicator queue and high-severity items.
          </p>
        </div>
        <Link
          href="/search"
          className="rounded border border-border px-3 py-2 text-sm hover:border-accent"
        >
          Search indicators
        </Link>
      </div>

      {loading && <p className="mt-6 text-sm text-foreground/70">Loading...</p>}
      {error && <p className="mt-6 text-sm text-red-400">{error}</p>}

      {!loading && !error && (
        <>
          <section className="mt-6 grid gap-4 sm:grid-cols-3">
            {cards.map((card) => (
              <div key={card.label} className="rounded border border-border bg-panel p-4">
                <p className="text-sm text-foreground/70">{card.label}</p>
                <p className="mt-2 text-3xl font-semibold text-accent">{card.value}</p>
              </div>
            ))}
          </section>

          <section className="mt-6 rounded border border-border bg-panel">
            <div className="border-b border-border px-4 py-3">
              <h2 className="font-semibold">High-severity indicators</h2>
            </div>
            {recent.length === 0 ? (
              <p className="p-4 text-sm text-foreground/70">
                No indicators with a severity score of 80 or higher.
              </p>
            ) : (
              <table className="w-full text-left text-sm">
                <thead className="text-foreground/60">
                  <tr>
                    <th className="px-4 py-2">Indicator</th>
                    <th className="px-4 py-2">Type</th>
                    <th className="px-4 py-2">Severity</th>
                    <th className="px-4 py-2">Status</th>
                  </tr>
                </thead>
                <tbody>
                  {recent.map((item) => (
                    <tr key={item.id} className="border-t border-border">
                      <td className="max-w-xs truncate px-4 py-2">{item.value}</td>
                      <td className="px-4 py-2">{item.type}</td>
                      <td className="px-4 py-2 text-accent">{item.severity_score}</td>
                      <td className="px-4 py-2">{item.status}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </section>
        </>
      )}
    </AppShell>
  );
}