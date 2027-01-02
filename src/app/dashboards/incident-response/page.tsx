"use client";

import { useEffect, useState } from "react";
import AppShell from "@/components/AppShell";
import { listIncidents, type IncidentSummary } from "@/lib/api";

export default function Page() {
  const [incidents, setIncidents] = useState<IncidentSummary[]>([]);
  const [counts, setCounts] = useState({ open: 0, contained: 0, closed: 0 });
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    let mounted = true;

    async function load() {
      try {
        const [all, open, contained, closed] = await Promise.all([
          listIncidents({ limit: 10 }),
          listIncidents({ status: "open", limit: 100 }),
          listIncidents({ status: "contained", limit: 100 }),
          listIncidents({ status: "closed", limit: 100 }),
        ]);
        if (!mounted) return;
        setIncidents(all);
        setCounts({
          open: open.length,
          contained: contained.length,
          closed: closed.length,
        });
      } catch {
        if (mounted) setError("Could not load incident data.");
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
    { label: "Open incidents", value: counts.open },
    { label: "Contained", value: counts.contained },
    { label: "Closed", value: counts.closed },
  ];

  return (
    <AppShell>
      <h1 className="text-2xl font-semibold">Incident Response Dashboard</h1>
      <p className="mt-1 text-sm text-foreground/70">
        Incident workload and the most recent response cases.
      </p>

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
              <h2 className="font-semibold">Recent incidents</h2>
            </div>
            {incidents.length === 0 ? (
              <p className="p-4 text-sm text-foreground/70">
                No incidents have been created yet.
              </p>
            ) : (
              <table className="w-full text-left text-sm">
                <thead className="text-foreground/60">
                  <tr>
                    <th className="px-4 py-2">Title</th>
                    <th className="px-4 py-2">Status</th>
                    <th className="px-4 py-2">Created</th>
                  </tr>
                </thead>
                <tbody>
                  {incidents.map((incident) => (
                    <tr key={incident.id} className="border-t border-border">
                      <td className="px-4 py-2">{incident.title}</td>
                      <td className="px-4 py-2">{incident.status}</td>
                      <td className="px-4 py-2">
                        {new Date(incident.created_at).toLocaleString()}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </section>

          <p className="mt-4 text-xs text-foreground/50">
            Incident records are simulated. No automatic containment action is performed.
          </p>
        </>
      )}
    </AppShell>
  );
}