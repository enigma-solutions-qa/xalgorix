package web

import (
	"reflect"
	"testing"
)

// Explicit operator selection wins over auto-classification, unknown ids are
// dropped, and valid ids come back in canonical A–R order.
func TestResolveScanSpecialists_ManualSelectionWins(t *testing.T) {
	ids, mode := resolveScanSpecialists([]string{"Q", "nope", "A"}, "passive",
		"this instruction mentions nothing and must be ignored", "example.com")
	if !reflect.DeepEqual(ids, []string{"A", "Q"}) {
		t.Fatalf("manual selection: got %v, want [A Q]", ids)
	}
	if mode != "passive" {
		t.Fatalf("mode: got %q, want passive", mode)
	}
}

// With no explicit selection, the request text is auto-classified.
func TestResolveScanSpecialists_AutoClassify(t *testing.T) {
	ids, mode := resolveScanSpecialists(nil, "",
		"Audit the Solidity smart contract for reentrancy", "")
	if !reflect.DeepEqual(ids, []string{"Q"}) {
		t.Fatalf("auto-classify smart-contract request: got %v, want [Q]", ids)
	}
	if mode != "" {
		t.Fatalf("mode should be empty when unset: got %q", mode)
	}
}

// Target alone is enough to auto-classify when no instruction is given.
func TestResolveScanSpecialists_AutoClassifyFromTarget(t *testing.T) {
	ids, _ := resolveScanSpecialists(nil, "", "", "https://app.example.com")
	found := false
	for _, id := range ids {
		if id == "A" {
			found = true
		}
	}
	if !found {
		t.Fatalf("a https:// target should classify as web (A): got %v", ids)
	}
}

func TestResolveScanSpecialists_InvalidModeNormalizesEmpty(t *testing.T) {
	_, mode := resolveScanSpecialists([]string{"A"}, "YOLO", "x", "y")
	if mode != "" {
		t.Fatalf("invalid mode should normalize to empty: got %q", mode)
	}
}

func TestResolveScanSpecialists_EmptyRequestNoSelection(t *testing.T) {
	ids, mode := resolveScanSpecialists(nil, "  ", "", "")
	if len(ids) != 0 || mode != "" {
		t.Fatalf("empty everything: got ids=%v mode=%q", ids, mode)
	}
}
