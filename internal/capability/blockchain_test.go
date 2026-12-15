package capability

import "testing"

func TestBlockchainRegistered(t *testing.T) {
	for _, id := range []string{"blockchain.slither_scan", "blockchain.invariant_fuzz"} {
		if _, ok := ByID(id); !ok {
			t.Errorf("%s not registered", id)
		}
	}
}

func TestSlitherParsesDetectorsHighOffersPivot(t *testing.T) {
	js := `{"success":true,"results":{"detectors":[
	  {"check":"reentrancy-eth","impact":"High","confidence":"Medium","description":"Reentrancy in withdraw()"},
	  {"check":"solc-version","impact":"Informational","confidence":"High","description":"old solc"}
	]}}`
	fs, _ := normalizeSlither(ExecResult{Output: js}, nil)
	if len(fs) != 2 {
		t.Fatalf("want 2 findings, got %+v", fs)
	}
	if fs[0].Severity != "high" || len(fs[0].Pivots) != 1 {
		t.Errorf("reentrancy should be high + offer a pivot, got sev=%q pivots=%+v", fs[0].Severity, fs[0].Pivots)
	}
	if fs[1].Severity != "info" || len(fs[1].Pivots) != 0 {
		t.Errorf("informational should be info + no pivot, got %+v", fs[1])
	}
}

func TestSlitherNoDetectorsClean(t *testing.T) {
	fs, _ := normalizeSlither(ExecResult{Output: `{"success":true,"results":{"detectors":[]}}`}, nil)
	if len(fs) != 1 || fs[0].Status != StatusClean {
		t.Fatalf("no detectors = %+v, want clean", fs)
	}
}

func TestSlitherUnparseableNotAssessable(t *testing.T) {
	fs, _ := normalizeSlither(ExecResult{Output: "Compilation error: cannot find solc"}, nil)
	if len(fs) != 1 || fs[0].Status != StatusNotAssessable {
		t.Fatalf("unparseable slither = %+v, want not_assessable", fs)
	}
}

func TestInvariantFalsifiedOffersPivot(t *testing.T) {
	fs, _ := normalizeInvariant(ExecResult{Output: "echidna_balance: falsified!\nCall sequence: ..."}, nil)
	if len(fs) != 1 || fs[0].Status != StatusFound || fs[0].Severity != "high" || len(fs[0].Pivots) != 1 {
		t.Fatalf("falsified = %+v", fs)
	}
	clean, _ := normalizeInvariant(ExecResult{Output: "echidna_balance: passing"}, nil)
	if len(clean) != 1 || clean[0].Status != StatusClean {
		t.Fatalf("passing = %+v, want clean", clean)
	}
}
