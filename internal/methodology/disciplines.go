package methodology

import "strings"

// disciplines.go adds the per-discipline methodologies (A–R) alongside the
// canonical web Phases. It is purely ADDITIVE: the web Phases (IDs 1–22),
// PhaseCount, PhaseName, PhaseIDs and the webui codegen are unchanged, so every
// existing consumer and the persisted 1–22 phase contract keep working. A
// discipline's phases carry globally-unique IDs (disjoint 100-blocks keyed on
// the letter's position) so a stored phase ID is unambiguous across disciplines.
//
// This is the registry/data layer only. Selecting a scan's methodology by
// discipline, rendering the per-discipline phase set in the UI, and adapting the
// agent coverage gates are the wiring slice (see METHODOLOGY_PER_DISCIPLINE.md);
// nothing here changes runtime behaviour until that wiring lands.

// Methodology is one discipline's ordered phase set. Discipline A reuses the
// canonical web Phases; B–R define their own.
type Methodology struct {
	Discipline string // "A".."R"
	Name       string
	Phases     []PhaseDefinition
}

// canonicalOrder is the fixed A–R ordering used to compose multi-discipline
// engagements deterministically.
const canonicalOrder = "ABCDEFGHIJKLMNOPQRS"

// phaseBlock builds an ordered phase set starting at base+1. Each item is
// {name, description}.
func phaseBlock(base int, items [][2]string) []PhaseDefinition {
	out := make([]PhaseDefinition, len(items))
	for i, it := range items {
		out[i] = PhaseDefinition{ID: base + i + 1, Name: it[0], Description: it[1]}
	}
	return out
}

// Methodologies maps each discipline id (A–R) to its methodology. A reuses the
// web Phases (IDs 1–22); B–R use disjoint id blocks at letterIndex*100.
var Methodologies = map[string]Methodology{
	"A": {Discipline: "A", Name: "Web Application Security", Phases: Phases},

	"B": {Discipline: "B", Name: "Network Security", Phases: phaseBlock(100, [][2]string{
		{"Host & Service Discovery", "Passive recon, topology and host discovery across the authorised network scope"},
		{"Port Scanning & Service Fingerprinting", "Port scanning and service/version fingerprinting of discovered hosts"},
		{"DNS & Domain Enumeration", "DNS record enumeration, zone/domain reconnaissance"},
		{"TLS & Certificate Assessment", "TLS/SSL configuration, certificate and protocol-strength assessment"},
		{"Protocol & Exposed-Service Analysis", "SMB/SNMP/SIP/VoIP and other exposed-service enumeration and weakness analysis"},
		{"Network Vulnerability Assessment", "Service vulnerability assessment against enumerated exposure"},
		{"Traffic & Firewall-Exposure Analysis", "Traffic analysis and firewall/exposure review within scope"},
		{"Finding Verification", "Validation and evidence collection for each candidate finding"},
		{"Final Report", "Findings, methodology disposition and honest completion"},
	})},

	"C": {Discipline: "C", Name: "Wi-Fi Security", Phases: phaseBlock(200, [][2]string{
		{"Adapter & Hardware Capability Check", "Verify 802.11 monitor-mode adapter presence and capability (attended); mark not-assessable when absent"},
		{"Wireless Environment Survey", "Discover Wi-Fi environment, SSIDs, channels, encryption posture"},
		{"Wi-Fi Encryption & Authentication Assessment", "WPA/WPA2/WPA3/WPS encryption and authentication posture assessment"},
		{"Handshake / PMKID Capture & Analysis", "Capture and analyse handshakes/PMKID for key-strength assessment (authorised)"},
		{"Client & Rogue-AP Exposure Analysis", "Client exposure, deauth/rogue-AP and misassociation risk analysis"},
		{"Finding Verification", "Validation and configuration recommendations with evidence"},
		{"Final Report", "Findings, methodology disposition and honest completion"},
	})},

	// D (Bluetooth) was split from the former combined C on 2026-12-14. Its block
	// is appended at 1800 (NOT 300, which stays with Cloud/E) so persisted phase
	// IDs never renumber across the re-letter.
	"D": {Discipline: "D", Name: "Bluetooth and BLE Security", Phases: phaseBlock(1800, [][2]string{
		{"Adapter & Hardware Capability Check", "Verify Bluetooth/BLE adapter/sniffer presence and capability (attended); mark not-assessable when absent"},
		{"Bluetooth / BLE Device Discovery", "Discover Bluetooth Classic and BLE devices in range"},
		{"Service & GATT Characteristic Enumeration", "Enumerate services, GATT characteristics and exposed profiles"},
		{"Pairing, Bonding & Encryption Assessment", "Pairing/bonding mode and link-layer encryption posture assessment"},
		{"Protocol-Weakness Analysis", "Protocol, service and configuration weakness analysis"},
		{"Finding Verification", "Validation and configuration recommendations with evidence"},
		{"Final Report", "Findings, methodology disposition and honest completion"},
	})},

	"E": {Discipline: "E", Name: "Cloud, Kubernetes and Container Security", Phases: phaseBlock(300, [][2]string{
		{"Cloud Asset & Service Discovery", "Discover cloud assets and services in the authorised account/scope"},
		{"IAM & Privilege Assessment", "Identity, role and privilege configuration assessment"},
		{"Storage & Network Exposure", "Storage, network and public-exposure review"},
		{"Kubernetes Config & Workload Security", "K8s cluster/workload configuration and policy assessment"},
		{"Container Image & Runtime Analysis", "Container image and runtime configuration analysis"},
		{"IaC & Config Scanning", "Infrastructure-as-code and configuration scanning"},
		{"Secrets & Credential Exposure", "Cloud secret, key and credential exposure checks"},
		{"Finding Verification", "Validation and evidence collection for each candidate finding"},
		{"Final Report", "Findings, methodology disposition and honest completion"},
	})},

	"F": {Discipline: "F", Name: "Mobile Application Security", Phases: phaseBlock(400, [][2]string{
		{"Package & Manifest Analysis", "APK/IPA package and manifest analysis"},
		{"Static Code Analysis", "Static analysis of decompiled application code"},
		{"Permission & Component Review", "Permission model and exported-component review"},
		{"Embedded Secrets & Crypto Handling", "Embedded secret detection and certificate/crypto handling"},
		{"Local Storage & Data Protection", "Local storage and sensitive-data-at-rest protection"},
		{"API & Network Communication", "Backend API and network communication security"},
		{"Dynamic Instrumentation & Auth/Session", "Dynamic instrumentation, authentication and session handling (device required)"},
		{"Finding Verification", "Validation and evidence collection for each candidate finding"},
		{"Final Report", "Findings, methodology disposition and honest completion"},
	})},

	"G": {Discipline: "G", Name: "Password Security and General Exploitation", Phases: phaseBlock(500, [][2]string{
		{"Credential & Hash Collection", "Gather supplied credentials/hashes for authorised auditing"},
		{"Hash Identification", "Identify hash types and formats"},
		{"Password Policy Assessment", "Assess password policy and storage posture"},
		{"Offline Hash Auditing", "Offline hash cracking/auditing in the authorised environment (approval-gated)"},
		{"Controlled Authentication Testing", "Controlled online authentication testing where authorised (approval-gated)"},
		{"Exploitation Validation", "Validate exploitation only in explicitly authorised environments (approval-gated)"},
		{"Final Report", "Findings, methodology disposition and honest completion"},
	})},

	"H": {Discipline: "H", Name: "PDF and Document Security", Phases: phaseBlock(600, [][2]string{
		{"Document Structure Analysis", "PDF/document structure and object analysis"},
		{"Metadata & Information Exposure", "Metadata and information-exposure review"},
		{"Embedded File & Active-Content Detection", "Embedded files, JavaScript and automatic-action detection"},
		{"Document Security Settings", "Document encryption, permission and signing settings"},
		{"Malformed & Suspicious-Object Detection", "Malformed-document and suspicious-object detection"},
		{"Finding Verification", "Validation and evidence collection for each candidate finding"},
		{"Final Report", "Findings, methodology disposition and honest completion"},
	})},

	"I": {Discipline: "I", Name: "Identity, IAM and Active Directory Security", Phases: phaseBlock(700, [][2]string{
		{"Identity Infrastructure Discovery", "Discover identity infrastructure and directory services"},
		{"LDAP & Directory Enumeration", "LDAP and directory enumeration"},
		{"Kerberos Assessment", "Kerberos configuration and ticket-abuse assessment"},
		{"AD CS / Certificate Services", "Active Directory Certificate Services assessment"},
		{"Entra ID / Federation Config", "Entra ID / federation / SSO configuration assessment"},
		{"IAM Privilege & Role Analysis", "IAM privilege, group and role-relationship analysis"},
		{"Token & JWT Inspection", "JWT/token inspection and authentication-flow review"},
		{"Identity Attack-Path Analysis", "Identity attack-path and privilege-escalation analysis"},
		{"Finding Verification", "Validation and evidence collection for each candidate finding"},
		{"Final Report", "Findings, methodology disposition and honest completion"},
	})},

	"J": {Discipline: "J", Name: "SAST, SCA and Secrets Security", Phases: phaseBlock(800, [][2]string{
		{"Source Inventory & Language Detection", "Inventory the source tree and detect languages/build systems"},
		{"Static Code Analysis", "SAST sweep for dangerous sinks and insecure patterns"},
		{"Dependency & Known-Vulnerable Components", "SCA for vulnerable dependencies and components"},
		{"Secret Detection", "Committed secret and credential detection"},
		{"License & Supply-Chain Review", "License and supply-chain risk review"},
		{"SBOM Generation", "Software bill-of-materials generation"},
		{"Container & Image Analysis", "Container image composition and vulnerability analysis"},
		{"Findings Validation & Deduplication", "Validate and deduplicate findings"},
		{"Final Report", "Findings, methodology disposition and honest completion"},
	})},

	"K": {Discipline: "K", Name: "Digital Forensics and Incident Response", Phases: phaseBlock(900, [][2]string{
		{"Evidence Preservation & Integrity", "Preserve evidence and verify integrity/hashing"},
		{"Disk & Filesystem Analysis", "Disk image and filesystem analysis"},
		{"File Recovery & Carving", "Deleted-file recovery and carving"},
		{"Timeline Analysis", "Super-timeline construction and analysis"},
		{"Memory Analysis", "Memory image analysis for processes and persistence"},
		{"Malware & Artifact Analysis", "Malware and artifact triage with YARA/signatures"},
		{"Incident Reconstruction", "Reconstruct the incident sequence"},
		{"Final Report", "Findings, methodology disposition and honest completion"},
	})},

	"L": {Discipline: "L", Name: "Reverse Engineering and Binary Analysis", Phases: phaseBlock(1000, [][2]string{
		{"Executable Identification & Triage", "Identify the executable, format and triage with checksec/capa"},
		{"Protections & Packing Analysis", "Analyse protections, obfuscation and packing"},
		{"Static Disassembly & Decompilation", "Disassembly and decompilation (radare2/ghidra)"},
		{"Function, Symbol & Capability Analysis", "Function/symbol/string and capability analysis"},
		{"Dynamic Debugging", "Dynamic debugging in a sandbox"},
		{"Firmware Analysis", "Firmware extraction and analysis"},
		{"Suspicious-Functionality Investigation", "Investigate suspicious or malicious functionality"},
		{"Final Report", "Findings, methodology disposition and honest completion"},
	})},

	"M": {Discipline: "M", Name: "Social Engineering Security Assessment", Phases: phaseBlock(1100, [][2]string{
		{"Email Security Posture", "SPF/DKIM/DMARC and spoofing-posture assessment"},
		{"Mail Infrastructure Validation", "Mail infrastructure and deliverability validation"},
		{"Phishing-Simulation Configuration", "Phishing-simulation platform and scenario configuration (draft only)"},
		{"Campaign Preparation", "Authorised campaign preparation and landing-page review"},
		{"Awareness Testing Execution", "Execute awareness testing only when explicitly authorised (approval-gated)"},
		{"Detection & Reporting", "Detection-rate measurement and reporting"},
		{"Final Report", "Findings, methodology disposition and honest completion"},
	})},

	"N": {Discipline: "N", Name: "Exploit Development and Binary Exploitation", Phases: phaseBlock(1200, [][2]string{
		{"Target Binary Analysis", "Analyse the supplied vulnerable binary in a sandbox"},
		{"Vulnerability Research", "Memory-corruption and vulnerability research"},
		{"Fuzzing", "Fuzz the target to surface crashes"},
		{"Crash Triage & Reproduction", "Triage and reproduce crashes deterministically"},
		{"Mitigation & Protection Analysis", "Analyse mitigations (ASLR/NX/canary/CFG) affecting exploitability"},
		{"Controlled Exploitability Assessment", "Assess exploitability with vetted primitives (approval-gated, sandbox)"},
		{"PoC Validation", "Validate a proof-of-concept in the sandbox (approval-gated)"},
		{"Final Report", "Findings, methodology disposition and honest completion"},
	})},

	"O": {Discipline: "O", Name: "AI, LLM, RAG and Agent Security", Phases: phaseBlock(1300, [][2]string{
		{"LLM Application Recon & Provider ID", "Recon the AI application and identify model/provider surface"},
		{"Direct Prompt Injection", "Direct prompt-injection testing"},
		{"Indirect / Stored Prompt Injection", "Indirect and stored prompt-injection testing"},
		{"Jailbreak & Guardrail Resistance", "Jailbreak resistance and guardrail-effectiveness testing"},
		{"System-Prompt & Sensitive-Info Disclosure", "System-prompt exposure and sensitive-information disclosure"},
		{"RAG & Vector-DB Security", "RAG retrieval and vector-database security, data poisoning"},
		{"Tool/Function-Calling & Agent Permissions", "Tool/function-calling abuse and agent-permission testing"},
		{"Excessive Agency & Memory Poisoning", "Excessive-agency and memory-poisoning testing"},
		{"Output Handling & Privacy/Retention", "Output-handling, privacy and retention assessment"},
		{"MCP & Multi-Agent Security", "MCP server and multi-agent interaction security"},
		{"Finding Verification", "Validation and evidence collection for each candidate finding"},
		{"Final Report", "Findings, methodology disposition and honest completion"},
	})},

	"P": {Discipline: "P", Name: "Database and Infrastructure Security", Phases: phaseBlock(1400, [][2]string{
		{"Database Discovery & Service Enumeration", "Discover and enumerate database and infrastructure services"},
		{"Authentication & Privilege Assessment", "Authentication and privilege assessment"},
		{"Configuration & Misconfiguration Review", "Service configuration and misconfiguration review"},
		{"Encryption & Access Controls", "Encryption-in-transit/at-rest and access-control review"},
		{"Network Exposure", "Network exposure of data services"},
		{"SMB/LDAP & Remote-Administration Exposure", "SMB/LDAP and remote-administration exposure (WinRM/RDP)"},
		{"Finding Verification", "Validation and evidence collection for each candidate finding"},
		{"Final Report", "Findings, methodology disposition and honest completion"},
	})},

	"Q": {Discipline: "Q", Name: "ICS, OT and Embedded Security", Phases: phaseBlock(1500, [][2]string{
		{"Industrial-Protocol Discovery", "Discover industrial protocols and devices (passive where possible)"},
		{"Modbus Assessment", "Modbus service assessment"},
		{"BACnet Assessment", "BACnet service assessment"},
		{"CAN-bus Inspection", "CAN-bus traffic inspection (hardware required)"},
		{"Serial-Interface Analysis", "Serial/debug interface analysis"},
		{"Firmware & Embedded-Device Security", "Firmware and embedded-device security analysis"},
		{"Config & Protocol Weakness Analysis", "Configuration and protocol weakness analysis"},
		{"Hardware-Dependency Assessment", "Assess and declare hardware/simulator dependencies; mark not-assessable when absent"},
		{"Final Report", "Findings, methodology disposition and honest completion"},
	})},

	"R": {Discipline: "R", Name: "Blockchain and Smart Contract Security", Phases: phaseBlock(1600, [][2]string{
		{"Source & Compiler Identification", "Solidity source review and compiler identification"},
		{"Static Analysis", "Static analysis with slither/wake"},
		{"Reentrancy & Access-Control Review", "Reentrancy and access-control review"},
		{"Arithmetic, Logic & Randomness Review", "Arithmetic/logic error and weak-randomness review"},
		{"Delegatecall & Upgradeability Review", "Delegatecall and upgradeability/proxy review"},
		{"Economic & Transaction-Logic Analysis", "Transaction and economic-logic analysis"},
		{"Invariant & Symbolic Testing", "Invariant (echidna/medusa) and symbolic (halmos) testing"},
		{"Bytecode Analysis", "EVM bytecode analysis"},
		{"Vulnerability Validation", "Validate candidate vulnerabilities"},
		{"Final Report", "Findings, methodology disposition and honest completion"},
	})},

	"S": {Discipline: "S", Name: "Red Team and Adversary Emulation", Phases: phaseBlock(1700, [][2]string{
		{"Planning & ATT&CK Mapping", "Adversary-emulation planning and ATT&CK technique mapping"},
		{"Technique Inventory", "Inventory techniques for the authorised exercise"},
		{"Atomic-Test Inventory", "Inventory atomic/named tests to execute"},
		{"Controlled Exercise Execution", "Execute named tests against the authorised range (approval-gated)"},
		{"Detection Validation", "Validate detections against executed techniques"},
		{"Defensive-Control Assessment", "Assess defensive-control efficacy"},
		{"Evidence Collection", "Collect evidence for each executed technique"},
		{"Detection & Response Reporting", "Detection/response findings and honest completion"},
	})},
}

// phaseByID indexes every phase across the web Phases and all discipline
// methodologies, for O(1) name/definition lookup by globally-unique ID.
var phaseByID = func() map[int]PhaseDefinition {
	m := make(map[int]PhaseDefinition)
	for _, p := range Phases {
		m[p.ID] = p
	}
	for _, md := range Methodologies {
		for _, p := range md.Phases {
			m[p.ID] = p
		}
	}
	return m
}()

// LookupPhase returns the phase definition for any globally-unique phase ID
// (web 1–22 or a discipline block), across all methodologies.
func LookupPhase(id int) (PhaseDefinition, bool) {
	p, ok := phaseByID[id]
	return p, ok
}

// AnyPhaseName returns the display name for any phase ID across all
// methodologies, or "" when unknown. (PhaseName stays web-only for back-compat.)
func AnyPhaseName(id int) string {
	if p, ok := phaseByID[id]; ok {
		return p.Name
	}
	return ""
}

// MethodologyFor returns the methodology for a single discipline id (A–R,
// case-insensitive), defaulting to the web methodology (A) for unknown/empty.
func MethodologyFor(disciplineID string) Methodology {
	if m, ok := Methodologies[strings.ToUpper(strings.TrimSpace(disciplineID))]; ok {
		return m
	}
	return Methodologies["A"]
}

// LightPhaseIDs returns this methodology's "light pass" phase subset: its
// first phase (entry reconnaissance/discovery) and its last phase (final
// report), skipping every deeper testing phase in between. A single-phase
// methodology returns just that one phase. This is the same shape as the
// web methodology's existing "Recon + report only" selection ([1, 22]),
// generalized so every discipline has an equivalent light-first option.
func (m Methodology) LightPhaseIDs() []int {
	if len(m.Phases) == 0 {
		return nil
	}
	first := m.Phases[0].ID
	last := m.Phases[len(m.Phases)-1].ID
	if first == last {
		return []int{first}
	}
	return []int{first, last}
}

// LightPhaseIDsFor returns the ordered light-pass phase id selection for the
// given disciplines, composed in canonical order like PhaseIDsFor. An empty
// selection defaults to discipline A's light pass (phases 1 and 22) —
// preserving today's default-scan behaviour.
func LightPhaseIDsFor(disciplineIDs []string) []int {
	if len(disciplineIDs) == 0 {
		return Methodologies["A"].LightPhaseIDs()
	}
	want := make(map[string]bool, len(disciplineIDs))
	for _, id := range disciplineIDs {
		want[strings.ToUpper(strings.TrimSpace(id))] = true
	}
	var out []int
	for _, r := range canonicalOrder {
		id := string(r)
		if want[id] {
			if md, ok := Methodologies[id]; ok {
				out = append(out, md.LightPhaseIDs()...)
			}
		}
	}
	if len(out) == 0 {
		return Methodologies["A"].LightPhaseIDs()
	}
	return out
}

// PhasesFor returns the ordered phases for the selected disciplines, composed in
// canonical A–R order and de-duplicated by discipline. An empty selection (or one
// that resolves to nothing) returns the web methodology (A), preserving current
// default behaviour.
func PhasesFor(disciplineIDs []string) []PhaseDefinition {
	if len(disciplineIDs) == 0 {
		return Methodologies["A"].Phases
	}
	want := make(map[string]bool, len(disciplineIDs))
	for _, id := range disciplineIDs {
		want[strings.ToUpper(strings.TrimSpace(id))] = true
	}
	var out []PhaseDefinition
	for _, r := range canonicalOrder {
		id := string(r)
		if want[id] {
			out = append(out, Methodologies[id].Phases...)
		}
	}
	if len(out) == 0 {
		return Methodologies["A"].Phases
	}
	return out
}

// PhaseIDsFor returns just the ordered phase IDs for the selected disciplines —
// the set a scan would carry as its methodology selection.
func PhaseIDsFor(disciplineIDs []string) []int {
	ph := PhasesFor(disciplineIDs)
	ids := make([]int, len(ph))
	for i, p := range ph {
		ids[i] = p.ID
	}
	return ids
}
