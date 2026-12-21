package capability

import (
	"strings"
	"testing"
)

func TestBlockchainExecCapabilityDeclaresIntrusiveApproval(t *testing.T) {
	caps := BlockchainExecCapabilities()
	if len(caps) != 1 {
		t.Fatalf("want exactly one Phase 1 capability, got %d", len(caps))
	}
	c := caps[0]
	if c.ID != "blockchain.anvil_poc" {
		t.Errorf("unexpected ID %q", c.ID)
	}
	if c.Effect != Intrusive {
		t.Errorf("want Effect=Intrusive (it really executes exploitation code), got %v", c.Effect)
	}
	if c.Mode != Approval {
		t.Errorf("want Mode=Approval (per-run human approval), got %v", c.Mode)
	}
	if c.TargetInput != "" {
		t.Errorf("want TargetInput empty — this capability must never take a live/remote target, got %q", c.TargetInput)
	}
	// ByID is the catalog a scan's specialist profile selects from; this
	// capability must NOT be reachable that way — it is reached only from
	// the dashboard's dedicated Phase 1 endpoint, one finding at a time.
	if _, ok := ByID(c.ID); ok {
		t.Errorf("blockchain.anvil_poc must not be registered in the scan-selectable catalog (ByID)")
	}
}

func TestDecideRefusesAnvilPoCWithoutApprovalOrHumanPresent(t *testing.T) {
	c := BlockchainExecCapabilities()[0]
	// No EngagementCtx at all: Intrusive+Approval with no Authority/RequireAuthority
	// wired must not silently allow — this exercises the real gate, not a
	// hand-rolled check, so a future change to Decide() cannot regress Phase 1
	// unnoticed.
	dec := Decide(c, "", EngagementCtx{})
	if dec.Action == ActAllow {
		t.Fatalf("an unauthorized call must never be allowed, got %+v", dec)
	}
}

func TestDecideAllowsAnvilPoCWhenAttendedApprovedAndAuthorized(t *testing.T) {
	c := BlockchainExecCapabilities()[0]
	ec := EngagementCtx{
		HumanPresent:    true,
		Authority:       AuthorityFunc(func(*Capability, string) (bool, string) { return true, "" }),
		ApprovalGranted: func(capID, _ string) bool { return capID == c.ID },
	}
	dec := Decide(c, "", ec)
	if dec.Action != ActAllow {
		t.Fatalf("expected ActAllow once attended+authorized+approved, got %+v", dec)
	}
}

func TestDecideRefusesAnvilPoCWhenAuthorityDenies(t *testing.T) {
	c := BlockchainExecCapabilities()[0]
	ec := EngagementCtx{
		HumanPresent:    true,
		Authority:       AuthorityFunc(func(*Capability, string) (bool, string) { return false, "disabled" }),
		ApprovalGranted: func(capID, _ string) bool { return capID == c.ID },
	}
	dec := Decide(c, "", ec)
	if dec.Action != ActRefuse {
		t.Fatalf("expected ActRefuse when Authority denies, got %+v", dec)
	}
}

func TestAnvilPoCArgvNeverLeavesLocalhost(t *testing.T) {
	argv, err := anvilPoCArgv("/opt/blockchain-samples/test/exports/x.t.sol", "XalgorixPoC_X")
	if err != nil {
		t.Fatalf("anvilPoCArgv: %v", err)
	}
	if len(argv) != 3 || argv[0] != "sh" || argv[1] != "-c" {
		t.Fatalf("expected a single sh -c script, got %+v", argv)
	}
	script := argv[2]
	for _, want := range []string{"anvil --host 127.0.0.1", "trap", "forge test"} {
		if !strings.Contains(script, want) {
			t.Errorf("script missing expected local-only anvil lifecycle fragment %q, got:\n%s", want, script)
		}
	}
	for _, forbidden := range []string{"http://0.0.0.0", "--fork-url"} {
		if strings.Contains(script, forbidden) {
			t.Errorf("script must never bind beyond 127.0.0.1 or fork a remote chain (found %q), got:\n%s", forbidden, script)
		}
	}
}

func TestAnvilPoCArgvRejectsEmptyInputs(t *testing.T) {
	if _, err := anvilPoCArgv("", "X"); err == nil {
		t.Error("expected an error for an empty test_file")
	}
	if _, err := anvilPoCArgv("/x.t.sol", ""); err == nil {
		t.Error("expected an error for an empty contract")
	}
}

func TestNormalizeAnvilPoCOutcomes(t *testing.T) {
	in := map[string]string{"test_file": "/opt/blockchain-samples/test/exports/x.t.sol"}

	pass, _ := normalizeAnvilPoC(ExecResult{Output: "Running 1 test for test/exports/x.t.sol\n[PASS] testKill() (gas: 123)\nXALGORIX_FORGE_EXIT_CODE:0"}, in)
	if len(pass) != 1 || pass[0].Status != StatusFound || pass[0].Severity != "critical" {
		t.Fatalf("PASS run should be StatusFound/critical, got %+v", pass)
	}

	fail, _ := normalizeAnvilPoC(ExecResult{Output: "[FAIL. Reason: assertion failed] testKill() (gas: 123)"}, in)
	if len(fail) != 1 || fail[0].Status != StatusNotAssessable {
		t.Fatalf("FAIL run should be not_assessable (never a silent pass), got %+v", fail)
	}

	notReady, _ := normalizeAnvilPoC(ExecResult{Output: "XALGORIX_ANVIL_NOT_READY\nsome anvil log"}, in)
	if len(notReady) != 1 || notReady[0].Status != StatusNotAssessable {
		t.Fatalf("anvil-not-ready should be not_assessable, got %+v", notReady)
	}
}
