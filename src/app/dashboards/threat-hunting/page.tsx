"use client";

import { useEffect, useState } from "react";
import Link from "next/link";
import AppShell from "@/components/AppShell";
import { listIndicators, type IndicatorSummary } from "@/lib/api";

export default function Page() {
  const [items, setItems] = useState<IndicatorSummary[]>([]);
  const [total, setTotal] = useState(0);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    let mounted = true;

    async function load() {
      try {
        const page = await listIndicators({ page_size: 100 });
        if (!mounted) return;
        setItems(page.items);
        setTotal(page.total);
      } catch {
        if (mounted) setError("Could not load threat-hunting data.");
      } finally {
        if (mounted) setLoading(false);
      }
    }

    load();
    return () => {
      mounted = false;
    };
  }, []);

  const typeCounts = items.reduce<Record<string, number>>((counts, item) => {
    counts[item.type] = (counts[item.type] ?? 0) + 1;
    return counts;
  }, {});

  const types = Object.entries(typeCounts).sort((a, b) => b[1] - a[1]);
  const topItems = items.slice(0, 10);

  return (
    <AppShell>
      <div className="flex items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold">Threat Hunting Dashboard</h1>
          <p className="mt-1 text-sm text-foreground/70">
            Priority indicators and the current indicator-type mix.
          </p>
        </div>
        <Link
          href="/search"
          className="rounded border border-border px-3 py-2 text-sm hover:border-accent"
        >
          Open indicator search
        </Link>
      </div>

      {loading && <p className="mt-6 text-sm text-foreground/70">Loading...</p>}
      {error && <p className="mt-6 text-sm text-red-400">{error}</p>}

      {!loading && !error && (
        <>
          <section className="mt-6 grid gap-4 sm:grid-cols-2">
            <div className="rounded border border-border bg-panel p-4">
              <p className="text-sm text-foreground/70">Total indicators</p>
              <p className="mt-2 text-3xl font-semibold text-accent">{total}</p>
            </div>
            <div className="rounded border border-border bg-panel p-4">
              <p className="text-sm text-foreground/70">Loaded for review</p>
              <p className="mt-2 text-3xl font-semibold text-accent">{items.length}</p>
            </div>
          </section>

          <section className="mt-6 rounded border border-border bg-panel">
            <div className="border-b border-border px-4 py-3">
              <h2 className="font-semibold">Top 10 indicators by severity</h2>
            </div>
            {topItems.length === 0 ? (
              <p className="p-4 text-sm text-foreground/70">
                No indicators are available.
              </p>
            ) : (
              <table className="w-full text-left text-sm">
                <thead className="text-foreground/60">
                  <tr>
                    <th className="px-4 py-2">Indicator</th>
                    <th className="px-4 py-2">Type</th>
                    <th className="px-4 py-2">Severity</th>
                    <th className="px-4 py-2">Last seen</th>
                  </tr>
                </thead>
                <tbody>
                  {topItems.map((item) => (
                    <tr key={item.id} className="border-t border-border">
                      <td className="max-w-xs truncate px-4 py-2">{item.value}</td>
                      <td className="px-4 py-2">{item.type}</td>
                      <td className="px-4 py-2 text-accent">{item.severity_score}</td>
                      <td className="px-4 py-2">
                        {new Date(item.last_seen).toLocaleDateString()}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </section>

          <section className="mt-6 rounded border border-border bg-panel p-4">
            <h2 className="font-semibold">Type mix in the loaded set</h2>
            {types.length === 0 ? (
              <p className="mt-2 text-sm text-foreground/70">
                No indicator types to show.
              </p>
            ) : (
              <ul className="mt-3 grid gap-2 sm:grid-cols-2 lg:grid-cols-4">
                {types.map(([type, count]) => (
                  <li
                    key={type}
                    className="flex items-center justify-between rounded border border-border px-3 py-2 text-sm"
                  >
                    <span>{type}</span>
                    <span className="text-accent">{count}</span>
                  </li>
                ))}
              </ul>
            )}
          </section>
        </>
      )}
    </AppShell>
  );
}