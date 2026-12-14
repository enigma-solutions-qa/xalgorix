package web

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

// The specialist selection must survive the on-disk persistence round-trip
// (records and the queue/schedule state are stored as JSON), so a saved or
// resumed scan keeps the operator's manual/multi selection. This guards the
// json tags on every persisted struct that mirrors recon_mode.
func TestSpecialistSelectionPersistsJSON(t *testing.T) {
	ids := []string{"A", "Q"}
	mode := "passive"

	t.Run("ScanRequest", func(t *testing.T) {
		in := ScanRequest{Specialists: ids, SpecialistMode: mode}
		var out ScanRequest
		specRoundTrip(t, in, &out)
		if !reflect.DeepEqual(out.Specialists, ids) || out.SpecialistMode != mode {
			t.Fatalf("got %v / %q", out.Specialists, out.SpecialistMode)
		}
	})
	t.Run("ScanRecord", func(t *testing.T) {
		in := ScanRecord{Specialists: ids, SpecialistMode: mode}
		var out ScanRecord
		specRoundTrip(t, in, &out)
		if !reflect.DeepEqual(out.Specialists, ids) || out.SpecialistMode != mode {
			t.Fatalf("got %v / %q", out.Specialists, out.SpecialistMode)
		}
	})
	t.Run("ScanInstance", func(t *testing.T) {
		in := ScanInstance{Specialists: ids, SpecialistMode: mode}
		var out ScanInstance
		// &in: ScanInstance holds a sync.RWMutex, so pass by pointer to avoid
		// copying the lock (go vet copylocks). json.Marshal(&in) is identical.
		specRoundTrip(t, &in, &out)
		if !reflect.DeepEqual(out.Specialists, ids) || out.SpecialistMode != mode {
			t.Fatalf("got %v / %q", out.Specialists, out.SpecialistMode)
		}
	})
	t.Run("ScanSchedule", func(t *testing.T) {
		in := ScanSchedule{Specialists: ids, SpecialistMode: mode}
		var out ScanSchedule
		specRoundTrip(t, in, &out)
		if !reflect.DeepEqual(out.Specialists, ids) || out.SpecialistMode != mode {
			t.Fatalf("got %v / %q", out.Specialists, out.SpecialistMode)
		}
	})
	t.Run("QueueState", func(t *testing.T) {
		in := QueueState{Specialists: ids, SpecialistMode: mode}
		var out QueueState
		specRoundTrip(t, in, &out)
		if !reflect.DeepEqual(out.Specialists, ids) || out.SpecialistMode != mode {
			t.Fatalf("got %v / %q", out.Specialists, out.SpecialistMode)
		}
	})

	// Empty selection stays empty and is omitted from the JSON (omitempty), so
	// scans that never pick a specialist persist byte-for-byte as before.
	t.Run("EmptyOmitted", func(t *testing.T) {
		b, err := json.Marshal(ScanInstance{})
		if err != nil {
			t.Fatal(err)
		}
		if got := string(b); strings.Contains(got, "specialists") || strings.Contains(got, "specialist_mode") {
			t.Fatalf("empty selection should be omitted, got %s", got)
		}
	})
}

func specRoundTrip(t *testing.T, in, out any) {
	t.Helper()
	b, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, out); err != nil {
		t.Fatal(err)
	}
}
