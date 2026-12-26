import { Suspense } from "react";
import AppShell from "@/components/AppShell";
import SearchResults from "@/components/SearchResults";

export default function SearchPage() {
  return (
    <AppShell>
      <h1 className="mb-4 text-2xl font-semibold">Search results</h1>
      <Suspense fallback={<p className="text-sm">Loading...</p>}>
        <SearchResults />
      </Suspense>
    </AppShell>
  );
}