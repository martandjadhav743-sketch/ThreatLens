"use client";

import { useEffect, useState, type FormEvent, type ReactNode } from "react";
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { useAuth } from "@/lib/auth";

const NAV = [
  {
    href: "/dashboards/executive",
    label: "Executive",
    roles: ["administrator", "executive"],
  },
  {
    href: "/dashboards/soc-analyst",
    label: "SOC Analyst",
    roles: ["administrator", "soc_analyst", "security_engineer"],
  },
  {
    href: "/dashboards/incident-response",
    label: "Incident Response",
    roles: ["administrator", "incident_responder"],
  },
  {
    href: "/dashboards/threat-hunting",
    label: "Threat Hunting",
    roles: ["administrator", "threat_hunter"],
  },
];

export default function AppShell({ children }: { children: ReactNode }) {
  const { user, loading, signOut } = useAuth();
  const router = useRouter();
  const pathname = usePathname();
  const [query, setQuery] = useState("");

  useEffect(() => {
    if (!loading && !user) {
      router.replace("/login");
    }
  }, [loading, user, router]);

  if (loading || !user) {
    return (
      <main className="flex flex-1 items-center justify-center text-sm text-foreground/70">
        Loading...
      </main>
    );
  }

  const links = NAV.filter((item) => item.roles.includes(user.role));
  const canSearch = user.permissions.includes("intel.search");

  function onSearch(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const q = query.trim();
    if (q) {
      router.push(`/search?q=${encodeURIComponent(q)}`);
    }
  }

  function onSignOut() {
    signOut();
    router.replace("/login");
  }

  return (
    <div className="flex flex-1">
      <aside className="flex w-56 flex-col border-r border-border bg-panel p-4">
        <Link href="/" className="mb-6 text-xl font-semibold text-accent">
          ThreatLens
        </Link>
        <nav className="flex flex-1 flex-col gap-1 text-sm">
          {links.map((item) => (
            <Link
              key={item.href}
              href={item.href}
              className={`rounded px-3 py-2 hover:bg-background ${
                pathname === item.href ? "bg-background text-accent" : ""
              }`}
            >
              {item.label}
            </Link>
          ))}
        </nav>
        <p className="text-xs text-foreground/50">
          Simulated data only. Defensive use.
        </p>
      </aside>

      <div className="flex flex-1 flex-col">
        <header className="flex items-center gap-4 border-b border-border bg-panel px-6 py-3">
          {canSearch ? (
            <form onSubmit={onSearch} className="flex-1">
              <input
                type="search"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Search indicators"
                aria-label="Search indicators"
                className="w-full max-w-md rounded border border-border bg-background px-3 py-1.5 text-sm outline-none focus:border-accent"
              />
            </form>
          ) : (
            <div className="flex-1" />
          )}
          <span className="text-sm text-foreground/70">
            {user.full_name} ({user.role})
          </span>
          <button
            type="button"
            onClick={onSignOut}
            className="rounded border border-border px-3 py-1.5 text-sm hover:border-accent"
          >
            Sign out
          </button>
        </header>
        <main className="flex-1 p-6">{children}</main>
      </div>
    </div>
  );
}