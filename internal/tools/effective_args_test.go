package tools

import "testing"

// A guard reads a call's destination from EffectiveArgs, so it must be exactly
// what Execute hands the tool: the raw text of a call made without parameter
// tags stands in for each required parameter the call left out.
func TestEffectiveArgsAreWhatExecuteRuns(t *testing.T) {
	r := NewRegistry()
	var got map[string]string
	r.Register(&Tool{
		Name: "send_request",
		Parameters: []Parameter{
			{Name: "method", Required: true}, {Name: "url", Required: true}, {Name: "body"},
		},
		Execute: func(args map[string]string) (Result, error) {
			got = args
			return Result{Output: "ok"}, nil
		},
	})

	for _, in := range []map[string]string{
		{"_raw": "https://lab.invalid/x"},
		{"_raw": "https://lab.invalid/x", "method": "POST"},
		{"method": "GET", "url": "https://lab.invalid/y", "body": "a=1"},
		{"url": "https://lab.invalid/z"},
	} {
		orig := len(in)
		eff := r.EffectiveArgs("send_request", in)
		if len(in) != orig {
			t.Fatalf("EffectiveArgs changed the caller's map: %v", in)
		}
		got = nil
		// The call that leaves a required parameter out is refused by Execute
		// and runs nothing; the others must run with the effective arguments.
		_, err := r.Execute("send_request", in)
		if _, missing := eff["method"]; (err != nil) != !missing || (got == nil) != !missing {
			t.Fatalf("%v: err=%v ran=%v, effective args %v", in, err, got != nil, eff)
		}
		if got != nil {
			if len(got) != len(eff) {
				t.Fatalf("%v: executed with %v, EffectiveArgs said %v", in, got, eff)
			}
			for k, v := range got {
				if eff[k] != v {
					t.Fatalf("%v: executed with %v, EffectiveArgs said %v", in, got, eff)
				}
			}
		}
	}

	eff := r.EffectiveArgs("send_request", map[string]string{"_raw": "https://lab.invalid/x"})
	if eff["url"] != "https://lab.invalid/x" || eff["method"] != "https://lab.invalid/x" {
		t.Fatalf("raw text was not mapped onto the required parameters: %v", eff)
	}
	if _, ok := eff["body"]; ok {
		t.Fatalf("raw text was mapped onto an optional parameter: %v", eff)
	}

	// A tool that is not registered: a plain copy.
	in := map[string]string{"_raw": "x"}
	out := r.EffectiveArgs("nope", in)
	out["added"] = "1"
	if len(in) != 1 || out["_raw"] != "x" {
		t.Fatalf("unregistered tool: in=%v out=%v", in, out)
	}
}
