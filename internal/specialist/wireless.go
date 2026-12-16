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

// IsBluetoothSlug reports whether a specialist slug denotes the BLUETOOTH
// discipline specifically (D, post-split "bluetooth-security"). The legacy
// combined slug ("wifi-bluetooth-security") contains "wifi" and is therefore
// NOT bluetooth-only — it keeps the combined Wi-Fi methodology.
func IsBluetoothSlug(slug string) bool {
	return strings.Contains(strings.ToLower(strings.TrimSpace(slug)), "bluetooth")
}

// IsWifiOnlySlug reports whether a specialist slug denotes a Wi-Fi discipline
// (C post-split, or the legacy combined discipline — both run the Wi-Fi
// methodology). "wifi"/"wi-fi"/"wireless" mark it.
func IsWifiOnlySlug(slug string) bool {
	s := strings.ToLower(strings.TrimSpace(slug))
	if s == "" {
		return false
	}
	for _, kw := range []string{"wifi", "wi-fi", "wireless"} {
		if strings.Contains(s, kw) {
			return true
		}
	}
	return false
}

// HasBluetoothOnlyDiscipline reports whether the selection resolves to the
// Bluetooth discipline (D) and NOT to any Wi-Fi discipline (C or the legacy
// combined one). It is how the engine tells "run the Bluetooth methodology"
// (D's own adapter/discovery pass) apart from "run the Wi-Fi methodology" —
// a pure-D selection must not fall into the Wi-Fi assessor, and a combined
// selection keeps the Wi-Fi one (its W6 covers Bluetooth).
func (c *Catalog) HasBluetoothOnlyDiscipline(keys []string) bool {
	if c == nil {
		return false
	}
	bt, wifi := false, false
	for _, k := range keys {
		p, ok := c.Lookup(k)
		if !ok {
			continue
		}
		if IsWifiOnlySlug(p.Slug) {
			wifi = true
		} else if IsBluetoothSlug(p.Slug) {
			bt = true
		}
	}
	return bt && !wifi
}
