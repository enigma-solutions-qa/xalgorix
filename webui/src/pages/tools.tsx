import { Wrench } from "lucide-react";
import { PlaceholderPage } from "@/components/placeholder-page";

export default function ToolExplorerPage() {
  return (
    <PlaceholderPage
      icon={Wrench}
      title="Tool Explorer"
      description="Browse the full supported Kali toolbox, see which tools are installed or missing, and launch individual tools directly."
      points={[
        "Complete supported tool inventory, grouped by discipline",
        "Installed / missing status for each tool",
        "Manual single-tool launch for experienced testers",
      ]}
    />
  );
}
