import { getLanguage, translate } from "@/i18n";

/**
 * Tooltip for an execution-mode badge. "passive" is a hard floor. The other modes
 * hold a specialist scan's typed capabilities, shell commands, HTTP requests and
 * browser to a recorded authorization and its scope; only typed capabilities are
 * also held for approval. The shell and request checks read text and are not a
 * sandbox, so these modes are never described as fully hard-enforced.
 */
export function modeTooltip(mode: string): string {
  return translate(getLanguage(), mode === "passive" ? "modes.badge.passive" : "modes.badge.other");
}
