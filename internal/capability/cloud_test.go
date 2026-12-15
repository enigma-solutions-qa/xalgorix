package capability

import "testing"

func TestCloudRegistered(t *testing.T) {
	for _, id := range []string{"cloud.iam_audit", "cloud.storage_exposure", "container.image_scan"} {
		if _, ok := ByID(id); !ok {
			t.Errorf("%s not registered", id)
		}
	}
}

func TestProwlerParsesFails(t *testing.T) {
	out := ExecResult{Output: "iam_root_mfa PASS ok\niam_password_policy FAIL HIGH no password policy\ns3_bucket_public FAIL CRITICAL bucket is public\n"}
	fs, _ := normalizeProwler(out, nil)
	if len(fs) != 2 {
		t.Fatalf("want 2 FAIL findings, got %+v", fs)
	}
	if fs[1].Severity != "critical" {
		t.Errorf("sev = %q, want critical", fs[1].Severity)
	}
}

func TestProwlerNoReportIsNotAssessable(t *testing.T) {
	fs, _ := normalizeProwler(ExecResult{Output: "Unable to locate credentials\n"}, nil)
	if len(fs) != 1 || fs[0].Status != StatusNotAssessable {
		t.Fatalf("no-report prowler = %+v, want not_assessable", fs)
	}
}

func TestTrivySeverityCounts(t *testing.T) {
	fs, _ := normalizeTrivy(ExecResult{Output: "Total: 7 (CRITICAL: 2, HIGH: 5, MEDIUM: 0, LOW: 0)"}, nil)
	if len(fs) != 2 {
		t.Fatalf("want crit+high findings (medium/low=0 skipped), got %+v", fs)
	}
}

func TestTrivyCleanImage(t *testing.T) {
	fs, _ := normalizeTrivy(ExecResult{Output: "Total: 0 (CRITICAL: 0, HIGH: 0)"}, nil)
	if len(fs) != 1 || fs[0].Status != StatusClean {
		t.Fatalf("clean image = %+v, want one clean finding", fs)
	}
}

func TestCloudCredentialGate(t *testing.T) {
	c, _ := ByID("cloud.iam_audit")
	fake := func(string, []string) (ExecResult, error) {
		return ExecResult{Output: "iam_password_policy FAIL HIGH weak"}, nil
	}
	// no credentials -> not_assessable, never executes
	rr := Run(c, map[string]string{}, EngagementCtx{CredentialPresent: func(string) bool { return false }}, fake)
	if rr.Status != StatusNotAssessable {
		t.Fatalf("no-creds cloud = %v, want not_assessable", rr.Status)
	}
	// credentials present -> runs
	rr = Run(c, map[string]string{}, EngagementCtx{CredentialPresent: func(string) bool { return true }}, fake)
	if rr.Status != StatusFound || len(rr.Findings) == 0 {
		t.Fatalf("creds cloud = %v; %+v", rr.Status, rr.Findings)
	}
}

func TestContainerImageScanNeedsNoCreds(t *testing.T) {
	c, _ := ByID("container.image_scan")
	fake := func(string, []string) (ExecResult, error) {
		return ExecResult{Output: "Total: 3 (CRITICAL: 1, HIGH: 2)"}, nil
	}
	// nil credential hook -> runs (benign local scan)
	rr := Run(c, map[string]string{"image": "alpine:3.19"}, EngagementCtx{}, fake)
	if rr.Status != StatusFound || len(rr.Findings) != 2 {
		t.Fatalf("image scan = %v; %+v", rr.Status, rr.Findings)
	}
}
