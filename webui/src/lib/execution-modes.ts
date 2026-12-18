import { getLanguage, translate } from "@/i18n";

/**
 * Tooltip for an execution-mode badge. "passive" is a hard floor. The other modes
 * are enforced for the typed capabilities only (authorization, scope, approvals)
 * and are NOT a control on the free-form shell, so they are never described as
 * fully hard-enforced.
 */
export function modeTooltip(mode: string): string {
  return translate(getLanguage(), mode === "passive" ? "modes.badge.passive" : "modes.badge.other");
}
