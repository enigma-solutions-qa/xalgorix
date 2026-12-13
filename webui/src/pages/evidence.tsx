import { FileSearch } from "lucide-react";
import { PlaceholderPage } from "@/components/placeholder-page";

export default function EvidencePage() {
  return (
    <PlaceholderPage
      icon={FileSearch}
      title="Evidence"
      description="Inspect the preserved technical evidence behind every finding — commands, raw tool output and the proof ledger."
      points={[
        "Per-finding evidence: requests, responses and commands",
        "Exploit-proven ledger entries with timestamps",
        "Export evidence alongside reports",
      ]}
    />
  );
}
