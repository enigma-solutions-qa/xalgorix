package capability

// catalog.go indexes the implemented capabilities so the wiring layer can map a
// profile's declared capability refs (profiles.yaml) to their implementations.
// All disciplines A–S are implemented here (the capability files registered in
// All() below). A specialist profile surfaces a subset of these via its
// `capabilities:` refs; some (e.g. Red Team / S) are reached via an engagement
// rather than a profile, so they are registered but not profile-surfaced.

// All returns every implemented capability, in registration order.
func All() []*Capability {
	var caps []*Capability
	caps = append(caps, WebCapabilities()...)           // A
	caps = append(caps, NetworkCapabilities()...)       // B
	caps = append(caps, WifiCapabilities()...)          // C (Wi-Fi, hardware-gated/attended)
	caps = append(caps, BluetoothCapabilities()...)     // D (Bluetooth & BLE, attended/approval)
	caps = append(caps, CloudCapabilities()...)         // E (Cloud/K8s/Container; credential-gated + benign image scan)
	caps = append(caps, DocumentCapabilities()...)      // H (PDF & Document, benign-only)
	caps = append(caps, ExploitDevCapabilities()...)    // N (Exploit Dev; static read-only + intrusive PoC validation)
	caps = append(caps, AICapabilities()...)            // O (AI/LLM/RAG/Agent; mutating/approval, own-model guarded)
	caps = append(caps, AppSecCapabilities()...)        // J (SAST/SCA/Secrets; read-only static, secrets redacted)
	caps = append(caps, RevengCapabilities()...)        // L (RE/Binary; read-only static triage)
	caps = append(caps, ForensicsCapabilities()...)     // K (DFIR; read-only, non-destructive, hashes recorded)
	caps = append(caps, IdentityCapabilities()...)      // I (Identity/AD; scope + credential + attended/approval)
	caps = append(caps, DatabaseCapabilities()...)      // P (Database/Infra; scope + credential + intrusive/approval)
	caps = append(caps, CredentialsCapabilities()...)   // G (Password/credentials; offline audit + rate-constrained auth test)
	caps = append(caps, MobileCapabilities()...)        // F (Mobile; static + device-gated dynamic)
	caps = append(caps, SocialCapabilities()...)        // M (Social; DMARC audit + attended/approval phishing-sim)
	caps = append(caps, ICSOTCapabilities()...)         // Q (ICS/OT; read-only, never writes to equipment)
	caps = append(caps, RedteamCapabilities()...)       // S (Red Team; inventory + attended/approval C2, never auto-launched)
	caps = append(caps, BlockchainCapabilities()...)    // R (Blockchain; offline/local static + invariant fuzz)
	caps = append(caps, ExploitLookupCapabilities()...) // exploitation (read-only exploit lookup)
	return caps
}

var (
	byID       = map[string]*Capability{}
	byToolName = map[string]*Capability{}
)

func init() {
	for _, c := range All() {
		byID[c.ID] = c
		byToolName[c.ToolName] = c
	}
}

// ByID looks up an implemented capability by its namespaced ID (e.g. "network.port_scan").
func ByID(id string) (*Capability, bool) { c, ok := byID[id]; return c, ok }

// ByToolName looks up an implemented capability by its model-facing tool name.
func ByToolName(name string) (*Capability, bool) { c, ok := byToolName[name]; return c, ok }
