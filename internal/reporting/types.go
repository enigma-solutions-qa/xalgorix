package reporting

// Vuln is the reporting-side projection of a vulnerability finding. Field
// shapes are kept in lock-step with internal/web.VulnSummary so that the
// web layer can convert by direct copy, but this package owns the
// definition for any non-web consumer (cloud Worker_Pool, future CLI).
type Vuln struct {
	ID                 string
	Title              string
	Severity           string
	Target             string
	Endpoint           string
	CVSS               float64
	CVSSVector         string
	Description        string
	Impact             string
	Method             string
	CVE                string
	CWE                string
	OWASP              string
	TechnicalAnalysis  string
	PoCDescription     string
	PoCScript          string
	Remediation        string
	Fix                string
	ExploitationProof  string
	VerificationMethod string
	Verified           bool
}

// Event is the reporting-side projection of a scan WebSocket event. Only
// the fields consulted by the recon-summary extractor and the tested-
// endpoints scraper are retained; the wire-protocol fields (timestamps,
// agent ids, parent target) are intentionally dropped because the report
// pipeline never reads them.
type Event struct {
	Type     string
	Content  string
	ToolName string
	ToolArgs map[string]string
	Output   string
	Error    string
}

// Scan is the reporting-side projection of a persisted scan record. It
// carries only the fields the PDF generator consumes: identity, target
// metadata, status, timing, branding, methodology selection, and the
// finding/event lists.
type Scan struct {
	ID          string
	Name        string
	Target      string
	StartedAt   string
	FinishedAt  string
	Status      string
	CompanyName string
	LogoPath    string
	Phases      []int
	// PhasesWorked lists phases the engine observed concrete work for.
	PhasesWorked []int
	// PhaseStatus is the authoritative derived per-phase disposition
	// ("completed"/"active"/"pending"/"blocked"/"not_applicable"/
	// "not_selected") keyed by decimal phase id.
	PhaseStatus map[string]string
	// PhaseReasons carries the auditable per-phase reason (N-A evidence,
	// blocked cause).
	PhaseReasons map[string]string
	// WirelessInterface, when set, is the radio adapter the assessment ran
	// against. It no longer decides the methodology on its own — a Wi-Fi/Bluetooth
	// scan runs the wireless methodology with no adapter too (see
	// WirelessMethodology); it is only used to name the adapter in the report.
	WirelessInterface string
	// WirelessMethodology, when true, renders the W1-W7 wireless methodology
	// instead of the web 22-phase methodology. It is set from the scan's selected
	// discipline (not the adapter), so it is true even when no radio was attached.
	WirelessMethodology bool
	// BluetoothAdapter, when set, is the HCI adapter the Bluetooth/BLE (D)
	// assessment ran against; it only names the adapter in the report.
	BluetoothAdapter string
	// BluetoothMethodology, when true, renders D's Bluetooth methodology
	// (B1-B7) instead of the web 22-phase methodology. Set from the scan's
	// selected discipline (or the adapter), mirroring WirelessMethodology.
	BluetoothMethodology bool
	Iterations        int
	ToolCalls         int
	TotalTokens       int
	Vulns             []Vuln
	Events            []Event
}
