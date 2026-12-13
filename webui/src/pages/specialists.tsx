import { ShieldCheck } from "lucide-react";
import { PlaceholderPage } from "@/components/placeholder-page";

export default function SpecialistsPage() {
  return (
    <PlaceholderPage
      icon={ShieldCheck}
      title="Specialist Assessments"
      description="Browse the 18 A–R security specialists and launch a focused assessment with the right methodology and scope."
      points={[
        "All 18 A–R disciplines with status and default execution mode",
        "Launch a specialist assessment, or let auto-classification choose",
        "Honest enforcement: only passive is a hard backend floor",
      ]}
    />
  );
}
