import { Bot } from "lucide-react";
import { PlaceholderPage } from "@/components/placeholder-page";

export default function AssistantPage() {
  return (
    <PlaceholderPage
      icon={Bot}
      title="AI Security Assistant"
      description="Describe an assessment in plain language and let the agent plan it, pick the specialists and tools, and run it — with full visibility and approvals."
      points={[
        "Persistent conversation with engagement and target context",
        "Visible execution plan: which specialist, which tools, progress",
        "Stop, pause, approve or reject supported operations",
        "Clear explanations when an operation cannot be performed",
      ]}
    />
  );
}
