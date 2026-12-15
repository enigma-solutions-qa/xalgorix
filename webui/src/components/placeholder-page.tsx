import type { LucideIcon } from "lucide-react";
import { Card, CardContent } from "@/components/ui/card";

/**
 * PlaceholderPage — an honest stand-in for a Phase-2 destination whose real
 * page is still being built. It keeps the unified navigation complete (no
 * dead links) while making clear the capability is not yet available, and
 * previews what it will do. Each subsequent slice replaces its page file's
 * body with the real implementation.
 */
export function PlaceholderPage({
  icon: Icon,
  title,
  description,
  points,
}: {
  icon: LucideIcon;
  title: string;
  description: string;
  points?: string[];
}) {
  return (
    <div className="space-y-4">
      <div>
        <h1 className="text-xl font-semibold tracking-tight">{title}</h1>
        <p className="mt-1 text-sm text-muted-foreground">{description}</p>
      </div>
      <Card>
        <CardContent className="flex flex-col items-center gap-4 py-12 text-center">
          <div className="flex h-12 w-12 items-center justify-center rounded-full border border-border bg-muted/40">
            <Icon className="h-6 w-6 text-muted-foreground" aria-hidden />
          </div>
          <div className="space-y-1">
            <p className="text-sm font-medium">Arriving in this build phase</p>
            <p className="mx-auto max-w-md text-xs text-muted-foreground">
              Part of the unified dashboard. This capability is being built now;
              the page is a placeholder so the full navigation is already in
              place.
            </p>
          </div>
          {points && points.length > 0 && (
            <ul className="mx-auto max-w-sm space-y-1 text-left text-xs text-muted-foreground">
              {points.map((p) => (
                <li key={p} className="flex gap-2">
                  <span className="text-primary">•</span>
                  <span>{p}</span>
                </li>
              ))}
            </ul>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
