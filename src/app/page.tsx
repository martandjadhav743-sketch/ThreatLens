import AppShell from "@/components/AppShell";

export default function Home() {
  return (
    <AppShell>
      <h1 className="text-2xl font-semibold">Welcome to ThreatLens</h1>
      <p className="mt-2 text-sm text-foreground/70">
        Choose a dashboard from the sidebar.
      </p>
    </AppShell>
  );
}