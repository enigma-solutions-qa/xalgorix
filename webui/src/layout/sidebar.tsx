import { NavLink } from "react-router-dom";
import {
  Activity,
  AlertOctagon,
  Bot,
  Clock,
  ExternalLink,
  FileSearch,
  FileText,
  Gauge,
  LayoutGrid,
  Mail,
  Plug,
  Radio,
  Server,
  Settings,
  ShieldAlert,
  ShieldCheck,
  Target,
  Terminal,
  Wrench,
} from "lucide-react";
import { cn } from "@/lib/utils";
import { useVersion } from "@/api/queries";
import { useI18n } from "@/i18n";

type NavItem = {
  to: string;
  labelKey: string;
  icon: typeof LayoutGrid;
  end?: boolean;
  soon?: boolean;
};

// Grouped navigation for the unified dashboard. The sections mirror the
// Phase-2 target structure. Items marked `soon` route to honest placeholder
// pages until their build slice lands (Tool Explorer, AI Assistant, etc.).
const NAV_GROUPS: { sectionKey?: string; items: NavItem[] }[] = [
  {
    items: [{ to: "/", labelKey: "nav.overview", icon: LayoutGrid, end: true }],
  },
  {
    sectionKey: "nav.section.assess",
    items: [
      { to: "/assistant", labelKey: "nav.assistant", icon: Bot },
      { to: "/scans", labelKey: "nav.engagements", icon: Target },
      { to: "/specialists", labelKey: "nav.specialists", icon: ShieldCheck },
      { to: "/tools", labelKey: "nav.tools", icon: Wrench },
    ],
  },
  {
    sectionKey: "nav.section.operate",
    items: [
      { to: "/live", labelKey: "nav.liveOps", icon: Radio },
      { to: "/findings", labelKey: "nav.findings", icon: ShieldAlert },
      { to: "/evidence", labelKey: "nav.evidence", icon: FileSearch },
      { to: "/reports", labelKey: "nav.reports", icon: FileText },
    ],
  },
  {
    sectionKey: "nav.section.manage",
    items: [
      { to: "/schedules", labelKey: "nav.schedules", icon: Clock },
      { to: "/instances", labelKey: "nav.instances", icon: Server },
      { to: "/email", labelKey: "nav.email", icon: Mail },
      { to: "/integrations", labelKey: "nav.integrations", icon: Plug },
    ],
  },
  {
    sectionKey: "nav.section.system",
    items: [{ to: "/settings", labelKey: "nav.settings", icon: Settings }],
  },
];

export function Sidebar({ onNavigate }: { onNavigate?: () => void }) {
  const { t } = useI18n();
  const { data: version } = useVersion();
  return (
    <aside className="flex h-full w-60 shrink-0 flex-col border-r border-border bg-card">
      <div className="flex h-14 items-center gap-2 border-b border-border px-4">
        <div className="flex h-8 w-8 items-center justify-center overflow-hidden rounded-md border border-border bg-background">
          <img src="/logo.png" alt="" className="h-full w-full object-cover" aria-hidden />
        </div>
        <div className="flex flex-col">
          <span className="text-sm font-semibold tracking-tight">Enigma Security</span>
          <span className="text-[10px] text-muted-foreground mono">
            {version?.version ? `v${version.version}` : t("sidebar.securityScanner")}
          </span>
        </div>
      </div>
      <nav className="flex-1 overflow-y-auto py-3" aria-label="Primary">
        {NAV_GROUPS.map((group, gi) => (
          <div key={group.sectionKey ?? `g${gi}`} className={gi > 0 ? "mt-3" : ""}>
            {group.sectionKey && (
              <div className="px-3 pb-1 text-[10px] font-medium uppercase tracking-wide text-muted-foreground/70">
                {t(group.sectionKey)}
              </div>
            )}
            <ul className="space-y-0.5 px-2">
              {group.items.map((item) => {
                const Icon = item.icon;
                return (
                  <li key={item.to}>
                    <NavLink
                      to={item.to}
                      end={item.end}
                      onClick={onNavigate}
                      className={({ isActive }) =>
                        cn(
                          "flex items-center gap-2.5 rounded-md px-2.5 py-1.5 text-sm transition-colors",
                          isActive
                            ? "bg-accent text-accent-foreground"
                            : "text-muted-foreground hover:bg-accent/40 hover:text-foreground",
                        )
                      }
                    >
                      <Icon className="h-3.5 w-3.5 shrink-0" aria-hidden />
                      <span className="truncate">{t(item.labelKey)}</span>
                      {item.soon && (
                        <span className="ml-auto shrink-0 rounded-sm border border-border bg-muted px-1 py-0.5 text-[9px] font-medium uppercase tracking-wide text-muted-foreground/80">
                          {t("nav.soon")}
                        </span>
                      )}
                    </NavLink>
                  </li>
                );
              })}
            </ul>
          </div>
        ))}
      </nav>
      <div className="px-2 pt-1">
        <div className="px-1 pb-1 text-[10px] font-medium uppercase tracking-wide text-muted-foreground/70">
          {t("sidebar.operator")}
        </div>
        <a
          href="http://127.0.0.1:7681"
          target="_blank"
          rel="noreferrer"
          onClick={onNavigate}
          className="flex items-center gap-2.5 rounded-md px-2.5 py-1.5 text-sm text-muted-foreground transition-colors hover:bg-accent/40 hover:text-foreground"
          title={t("sidebar.terminalTitle")}
        >
          <Terminal className="h-3.5 w-3.5" aria-hidden />
          <span>{t("sidebar.terminal")}</span>
          <ExternalLink className="ml-auto h-3 w-3 opacity-50" aria-hidden />
        </a>
        <a
          href="http://127.0.0.1:7683"
          target="_blank"
          rel="noreferrer"
          onClick={onNavigate}
          className="flex items-center gap-2.5 rounded-md px-2.5 py-1.5 text-sm text-muted-foreground transition-colors hover:bg-accent/40 hover:text-foreground"
          title={t("sidebar.consoleTitle")}
        >
          <Gauge className="h-3.5 w-3.5" aria-hidden />
          <span>{t("sidebar.console")}</span>
          <ExternalLink className="ml-auto h-3 w-3 opacity-50" aria-hidden />
        </a>
      </div>
      <div className="border-t border-border px-4 py-3 text-[10px] text-muted-foreground mono">
        <div className="flex items-center gap-1.5">
          <Activity className="h-3 w-3" aria-hidden />
          <span>{t("sidebar.localScanner")}</span>
        </div>
        <div className="mt-1 flex items-center gap-1.5 opacity-70">
          <AlertOctagon className="h-3 w-3" aria-hidden />
          <span>{t("sidebar.commandHint")}</span>
        </div>
      </div>
    </aside>
  );
}
