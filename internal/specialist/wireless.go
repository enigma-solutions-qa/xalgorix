package specialist

import "strings"

// wirelessSlugMarkers are the substrings that mark a specialist slug as a
// Wi-Fi/Bluetooth (radio) discipline. Matching on the slug — not on a catalog
// letter — keeps the wireless-methodology decision robust across the A–R→A–S
// re-letter and the C→(C=Wi-Fi, D=Bluetooth) split: whether the discipline ships
// as the combined "wifi-bluetooth-security" or a post-split "wifi-security" /
// "bluetooth-security", the slug still carries one of these markers.
var wirelessSlugMarkers = []string{"wifi", "wi-fi", "wireless", "bluetooth"}

// IsWirelessSlug reports whether a specialist slug denotes a Wi-Fi/Bluetooth
// (radio) discipline. The match is a case-insensitive substring test against
// wirelessSlugMarkers, so it is intentionally split- and re-letter-agnostic.
func IsWirelessSlug(slug string) bool {
	s := strings.ToLower(strings.TrimSpace(slug))
	if s == "" {
		return false
	}
	for _, kw := range wirelessSlugMarkers {
		if strings.Contains(s, kw) {
			return true
		}
	}
	return false
}

// HasWirelessDiscipline reports whether any of the given specialist keys (catalog
// ids A–S or slugs, as accepted by Lookup) resolves to a Wi-Fi/Bluetooth (radio)
// discipline. Unknown keys are ignored. It is the catalog-backed way for the
// engine to decide, from the SELECTED disciplines alone, that a scan should run
// the wireless W1-W7 methodology rather than the 22-phase web methodology —
// independent of whether a live radio adapter is attached.
func (c *Catalog) HasWirelessDiscipline(keys []string) bool {
	if c == nil {
		return false
	}
	for _, k := range keys {
		if p, ok := c.Lookup(k); ok && IsWirelessSlug(p.Slug) {
			return true
		}
	}
	return false
}
