package capability

import (
	"testing"

	"github.com/xalgord/xalgorix/v4/internal/methodology"
)

// Every capability in the phase map must be a REAL registered capability — the
// map cannot drift to a non-existent id.
func TestCapabilityPhaseMapReferencesRealCapabilities(t *testing.T) {
	for id := range capabilityPhase {
		if _, ok := ByID(id); !ok {
			t.Errorf("capabilityPhase maps %q, which is not a registered capability", id)
		}
	}
}

// Every phase in the map must be a GENUINE phase of its discipline's methodology
// — the map cannot invent coverage for a phase that does not exist. (All seeded
// entries are network/"B".)
func TestCapabilityPhaseMapReferencesRealPhases(t *testing.T) {
	valid := map[int]bool{}
	for _, p := range methodology.MethodologyFor("B").Phases {
		valid[p.ID] = true
	}
	for id, phase := range capabilityPhase {
		if !valid[phase] {
			t.Errorf("capability %q maps to phase %d, which is not a network (B) methodology phase", id, phase)
		}
	}
}

func TestPhasesCoveredDedupsAndSorts(t *testing.T) {
	got := PhasesCovered([]string{
		"network.masscan",  // 102
		"network.port_scan", // 102 (dup phase)
		"network.dns_enum",  // 103
		"network.host_discovery", // 101
		"unmapped.capability",    // ignored
	})
	want := []int{101, 102, 103}
	if len(got) != len(want) {
		t.Fatalf("covered = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("covered = %v, want %v", got, want)
		}
	}
}

func TestPhaseForUnmapped(t *testing.T) {
	if _, ok := PhaseFor("web.sqli_probe"); ok {
		t.Error("web.sqli_probe is not seeded; PhaseFor should report unmapped, not a fabricated phase")
	}
	if p, ok := PhaseFor("network.port_scan"); !ok || p != 102 {
		t.Errorf("network.port_scan should map to phase 102, got %d ok=%v", p, ok)
	}
}

func TestMappedCapabilityIDsSorted(t *testing.T) {
	ids := MappedCapabilityIDs()
	if len(ids) != len(capabilityPhase) {
		t.Fatalf("MappedCapabilityIDs len = %d, want %d", len(ids), len(capabilityPhase))
	}
	for i := 1; i < len(ids); i++ {
		if ids[i-1] > ids[i] {
			t.Fatalf("MappedCapabilityIDs not sorted: %v", ids)
		}
	}
}
