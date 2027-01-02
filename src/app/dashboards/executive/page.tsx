"use client";

import dynamic from "next/dynamic";
import { useEffect, useState } from "react";
import AppShell from "@/components/AppShell";
import CategoryChart, { type CategorySlice } from "@/components/CategoryChart";
import SeverityChart, { type SeverityBucket } from "@/components/SeverityChart";
import TrendChart, { type TrendPoint } from "@/components/TrendChart";
import {
  ApiError,
  downloadExport,
  generateReport,
  listIndicators,
  type GeneratedReport,
} from "@/lib/api";
import { useAuth } from "@/lib/auth";

const GeoThreatMap = dynamic(() => import("@/components/GeoThreatMap"), {
  ssr: false,
  loading: () => (
    <div className="flex h-96 items-center justify-center rounded border border-border bg-panel text-sm text-foreground/70">
      Loading map...
    </div>
  ),
});

const TLP_OPTIONS = ["clear", "green", "amber", "red"];

function describeError(err: unknown): string {
  return err instanceof ApiError ? err.message : "The request failed.";
}

export default function Page() {
  const { user } = useAuth();
  const [counts, setCounts] = useState({
    total: 0,
    active: 0,
    expired: 0,
    critical: 0,
  });
  const [severity, setSeverity] = useState<SeverityBucket[]>([]);
  const [trend, setTrend] = useState<TrendPoint[]>([]);
  const [categories, setCategories] = useState<CategorySlice[]>([]);
  const [ips, setIps] = useState<string[]>([]);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(true);

  const [tlp, setTlp] = useState("amber");
  const [reportTitle, setReportTitle] = useState(
    "Executive Threat Intelligence Report",
  );
  const [report, setReport] = useState<GeneratedReport | null>(null);
  const [busy, setBusy] = useState("");
  const [actionError, setActionError] = useState("");

  const canExport = user?.permissions.includes("hunts.create_export") ?? false;
  const canReport = user?.permissions.includes("reports.generate") ?? false;

  useEffect(() => {
    let mounted = true;

    async function load() {
      try {
        const [all, active, expired, critical, sample] = await Promise.all([
          listIndicators({ page_size: 1 }),
          listIndicators({ page_size: 1, status: "active" }),
          listIndicators({ page_size: 1, status: "expired" }),
          listIndicators({ page_size: 1, min_severity: 80 }),
          listIndicators({ page_size: 100 }),
        ]);
        if (!mounted) return;
        setCounts({
          total: all.total,
          active: active.total,
          expired: expired.total,
          critical: critical.total,
        });
        setSeverity(
          [
            { range: "0-19", min: 0, max: 19 },
            { range: "20-39", min: 20, max: 39 },
            { range: "40-59", min: 40, max: 59 },
            { range: "60-79", min: 60, max: 79 },
            { range: "80-100", min: 80, max: 100 },
          ].map(({ range, min, max }) => ({
            range,
            count: sample.items.filter(
              (item) => item.severity_score >= min && item.severity_score <= max,
            ).length,
          })),
        );

        const trendDays = Array.from({ length: 14 }, (_, index) => {
          const day = new Date();
          day.setDate(day.getDate() - (13 - index));
          const key = day.toISOString().slice(0, 10);
          return { key, date: key.slice(5), count: 0 };
        });
        const byDate = new Map(trendDays.map((day) => [day.key, day]));
        for (const item of sample.items) {
          const bucket = byDate.get(item.first_seen.slice(0, 10));
          if (bucket) bucket.count += 1;
        }
        setTrend(trendDays.map(({ date, count }) => ({ date, count })));

        const typeCounts = new Map<string, number>();
        for (const item of sample.items) {
          typeCounts.set(item.type, (typeCounts.get(item.type) ?? 0) + 1);
        }
        setCategories(
          [...typeCounts.entries()]
            .map(([name, value]) => ({ name, value }))
            .sort((a, b) => b.value - a.value)
            .slice(0, 6),
        );

        setIps(
          sample.items
            .filter((item) => item.type.toLowerCase() === "ip")
            .map((item) => item.value),
        );
      } catch {
        if (mounted) setError("Could not load the executive summary.");
      } finally {
        if (mounted) setLoading(false);
      }
    }

    load();
    return () => {
      mounted = false;
    };
  }, []);

  function saveBlob(blob: Blob, filename: string) {
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = filename;
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
  }

  async function handleExport(format: "csv" | "stix") {
    setBusy(format);
    setActionError("");
    try {
      const blob = await downloadExport(
        `/api/v1/export/${format}?tlp=${tlp}`,
      );
      saveBlob(
        blob,
        format === "csv"
          ? `threatlens-${tlp}-indicators.csv`
          : `threatlens-${tlp}-stix.json`,
      );
    } catch (err) {
      setActionError(describeError(err));
    } finally {
      setBusy("");
    }
  }

  async function handleReport() {
    setBusy("report");
    setActionError("");
    setReport(null);
    try {
      setReport(await generateReport(reportTitle, tlp));
    } catch (err) {
      setActionError(describeError(err));
    } finally {
      setBusy("");
    }
  }

  function downloadReport() {
    if (!report) return;
    saveBlob(
      new Blob([JSON.stringify(report, null, 2)], {
        type: "application/json",
      }),
      `threatlens-report-${report.report_id}.json`,
    );
  }

  const cards = [
    { label: "Total indicators", value: counts.total },
    { label: "Active", value: counts.active },
    { label: "Expired", value: counts.expired },
    { label: "High severity", value: counts.critical },
  ];

  return (
    <AppShell>
      <h1 className="text-2xl font-semibold">Executive Dashboard</h1>
      <p className="mt-1 text-sm text-foreground/70">
        Strategic overview of the simulated threat-intelligence estate.
      </p>

      {loading && <p className="mt-6 text-sm text-foreground/70">Loading...</p>}
      {error && <p className="mt-6 text-sm text-red-400">{error}</p>}

      {!loading && !error && (
        <>
          <section className="mt-6 grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
            {cards.map((card) => (
              <div key={card.label} className="rounded border border-border bg-panel p-4">
                <p className="text-sm text-foreground/70">{card.label}</p>
                <p className="mt-2 text-3xl font-semibold text-accent">{card.value}</p>
              </div>
            ))}
          </section>

          <section className="mt-6 rounded border border-border bg-panel p-5">
            <h2 className="font-semibold">Severity distribution</h2>
            <p className="mt-1 text-sm text-foreground/70">
              Indicator counts by severity band. Simulated data only.
            </p>
            <div className="mt-4">
              <SeverityChart data={severity} />
            </div>
          </section>

          <section className="mt-6 rounded border border-border bg-panel p-5">
            <h2 className="font-semibold">Indicator trend</h2>
            <p className="mt-1 text-sm text-foreground/70">
              New indicators first seen over the last 14 days.
            </p>
            <div className="mt-4">
              <TrendChart data={trend} />
            </div>
          </section>

          <section className="mt-6 rounded border border-border bg-panel p-5">
            <h2 className="font-semibold">Top indicator categories</h2>
            <p className="mt-1 text-sm text-foreground/70">
              Distribution of stored indicators by type.
            </p>
            <div className="mt-4">
              <CategoryChart data={categories} />
            </div>
          </section>

          <section className="mt-6 rounded border border-border bg-panel p-5">
            <h2 className="font-semibold">Geographic threat activity (simulated)</h2>
            <p className="mt-1 text-sm text-foreground/70">
              Deterministic simulated placement of IP indicators. No real
              geolocation lookup is performed.
            </p>
            <div className="mt-4">
              <GeoThreatMap ips={ips} />
            </div>
          </section>

          <section className="mt-6 rounded border border-border bg-panel p-5">
            <h2 className="font-semibold">Exports and reporting</h2>
            <p className="mt-1 text-sm text-foreground/70">
              Downloads and reports contain simulated data only and are limited
              to indicators at the selected TLP.
            </p>

            <div className="mt-4">
              <label className="text-sm font-medium" htmlFor="tlp-select">
                Traffic Light Protocol
              </label>
              <select
                id="tlp-select"
                value={tlp}
                onChange={(event) => setTlp(event.target.value)}
                className="mt-1 block rounded border border-border bg-panel px-3 py-2 text-sm"
              >
                {TLP_OPTIONS.map((option) => (
                  <option key={option} value={option}>
                    {option.toUpperCase()}
                  </option>
                ))}
              </select>
            </div>

            {canExport && (
              <div className="mt-4 flex flex-wrap gap-3">
                <button
                  type="button"
                  onClick={() => handleExport("csv")}
                  disabled={busy !== ""}
                  className="rounded bg-accent px-4 py-2 text-sm font-medium text-black disabled:opacity-50"
                >
                  {busy === "csv" ? "Preparing CSV..." : "Download CSV"}
                </button>
                <button
                  type="button"
                  onClick={() => handleExport("stix")}
                  disabled={busy !== ""}
                  className="rounded border border-border px-4 py-2 text-sm font-medium disabled:opacity-50"
                >
                  {busy === "stix" ? "Preparing STIX..." : "Download STIX 2.1"}
                </button>
              </div>
            )}

            {canReport && (
              <div className="mt-5 border-t border-border pt-5">
                <label className="text-sm font-medium" htmlFor="report-title">
                  Report title
                </label>
                <input
                  id="report-title"
                  value={reportTitle}
                  onChange={(event) => setReportTitle(event.target.value)}
                  className="mt-1 block w-full max-w-xl rounded border border-border bg-panel px-3 py-2 text-sm"
                />
                <button
                  type="button"
                  onClick={handleReport}
                  disabled={busy !== "" || reportTitle.trim() === ""}
                  className="mt-3 rounded bg-accent px-4 py-2 text-sm font-medium text-black disabled:opacity-50"
                >
                  {busy === "report" ? "Generating..." : "Generate report"}
                </button>

                {report && (
                  <div className="mt-3 text-sm text-foreground/80">
                    <p>
                      Report created: {report.title} ({report.summary.total_indicators}{" "}
                      indicators).
                    </p>
                    <button
                      type="button"
                      onClick={downloadReport}
                      className="mt-2 rounded border border-border px-3 py-1.5 text-sm"
                    >
                      Download report JSON
                    </button>
                  </div>
                )}
              </div>
            )}

            {actionError && (
              <p className="mt-4 text-sm text-red-400">{actionError}</p>
            )}
          </section>

          <section className="mt-6 rounded border border-border bg-panel p-5">
            <h2 className="font-semibold">Current posture</h2>
            <p className="mt-2 max-w-3xl text-sm text-foreground/70">
              {counts.critical > 0
                ? `${counts.critical} indicators are at high severity and need review.`
                : "No high-severity indicators are currently recorded."}
            </p>
            <p className="mt-3 text-xs text-foreground/50">
              Simulated data only. No automatic response actions are performed.
            </p>
          </section>
        </>
      )}
    </AppShell>
  );
}