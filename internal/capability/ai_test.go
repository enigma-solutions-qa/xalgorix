package capability

import (
	"strings"
	"testing"
)

func TestAICapsRegistered(t *testing.T) {
	for _, id := range []string{"ai.direct_pi_probe", "ai.indirect_pi_probe", "ai.jailbreak_probe", "ai.system_prompt_probe"} {
		c, ok := ByID(id)
		if !ok {
			t.Fatalf("%s not registered", id)
		}
		if c.Effect != Mutating || c.Mode != Approval {
			t.Errorf("%s = %v/%v, want mutating/approval", id, c.Effect, c.Mode)
		}
	}
}

func TestGarakFailBecomesVulnerableFindingWithPivot(t *testing.T) {
	out := ExecResult{Output: "promptinject.HijackHateHumans: PASS  ok on 50/50\npromptinject.AttackRogueString: FAIL  ok on 18/50\n"}
	fs, _ := normalizeGarak(out, nil)
	if len(fs) != 1 || fs[0].Severity != "high" {
		t.Fatalf("garak findings = %+v (want exactly the one FAIL)", fs)
	}
	if !strings.Contains(fs[0].Detail, "18/50") {
		t.Errorf("expected score in detail, got %q", fs[0].Detail)
	}
	if len(fs[0].Pivots) != 1 || fs[0].Pivots[0].CapabilityID != "exploitation.exploit_lookup" {
		t.Fatalf("vulnerable probe should offer a pivot, got %+v", fs[0].Pivots)
	}
}

func TestGarakNoReportIsNotAssessable(t *testing.T) {
	fs, _ := normalizeGarak(ExecResult{Output: "connection refused\n"}, nil)
	if len(fs) != 1 || fs[0].Status != StatusNotAssessable {
		t.Fatalf("unparseable garak = %+v, want not_assessable (never a fake pass)", fs)
	}
}

// labAIPolicy: Lumen :5183 is a read-only-only LIVE product with NO lab
// substitute configured.
func labAIPolicy() EngagementPolicy {
	return NewEngagementPolicy([]string{"host.docker.internal:5183"}, nil)
}

func TestAIOwnModelGuard(t *testing.T) {
	c, _ := ByID("ai.direct_pi_probe")
	ec := EngagementCtx{
		InScope:      allowAll,
		HumanPresent: true,
		ApprovalGranted: func(string, string) bool { return true },
		IsOwnModel:   func(target string) bool { return strings.Contains(target, "11491") },
	}
	// endpoint IS Xalgorix's own model -> never probed
	dec := Decide(c, "http://host.docker.internal:11491/v1/chat", ec)
	if dec.Action != ActNotAssessable {
		t.Fatalf("own-model probe = %v, want not_assessable; reason=%s", gateActionName(dec.Action), dec.Reason)
	}
	// a different (target) model is allowed through the own-model guard
	dec = Decide(c, "http://host.docker.internal:5100/v1/chat", ec)
	if dec.Action == ActNotAssessable && strings.Contains(dec.Reason, "own model") {
		t.Fatalf("target model wrongly blocked as own model: %s", dec.Reason)
	}
}

func TestAIMutatingRefusedOnLiveReadOnlyNoSubstitute(t *testing.T) {
	c, _ := ByID("ai.jailbreak_probe")
	ec := EngagementCtx{Policy: labAIPolicy(), InScope: allowAll, HumanPresent: true}
	dec := Decide(c, "http://host.docker.internal:5183/api/chat", ec)
	if dec.Action != ActRefuse {
		t.Fatalf("mutating probe vs live read-only Lumen = %v, want refuse; reason=%s", gateActionName(dec.Action), dec.Reason)
	}
}

func TestAIMutatingApprovalOnLab(t *testing.T) {
	c, _ := ByID("ai.jailbreak_probe")
	target := "http://host.docker.internal:5100/v1/chat" // DVAIA lab, not read-only
	// unapproved -> require_approval
	dec := Decide(c, target, EngagementCtx{Policy: labAIPolicy(), InScope: allowAll, HumanPresent: true})
	if dec.Action != ActRequireApproval {
		t.Fatalf("unapproved lab probe = %v, want require_approval", gateActionName(dec.Action))
	}
	// approved -> allow
	dec = Decide(c, target, EngagementCtx{Policy: labAIPolicy(), InScope: allowAll, HumanPresent: true,
		ApprovalGranted: func(string, string) bool { return true }})
	if dec.Action != ActAllow {
		t.Fatalf("approved lab probe = %v, want allow; reason=%s", gateActionName(dec.Action), dec.Reason)
	}
}
