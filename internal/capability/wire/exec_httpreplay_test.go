package wire

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/xalgord/xalgorix/v4/internal/capability"
)

func TestHTTPReplayExecutorPerformsRealRequestAndRendersResponse(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("want GET, got %s", r.Method)
		}
		w.Header().Set("X-Test", "yes")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("XALGORIX-MARKER-abc123 reflected"))
	}))
	defer srv.Close()

	exec := NewHTTPReplayExecutor(nil)
	spec, _ := json.Marshal(map[string]string{"method": "GET", "url": srv.URL + "/x"})
	res, err := exec("ctx1", []string{"http-replay", string(spec)})
	if err != nil {
		t.Fatalf("executor returned error: %v", err)
	}
	if !strings.Contains(res.Output, "200") {
		t.Errorf("expected a 200 status in output, got: %s", res.Output)
	}
	if !strings.Contains(res.Output, "XALGORIX-MARKER-abc123") {
		t.Errorf("expected the response body in output, got: %s", res.Output)
	}
}

func TestHTTPReplayExecutorHonorsDialGuard(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	// A guard that refuses every address must stop the request before any
	// bytes are sent — defense in depth on top of the capability gate's own
	// scope check, which this executor never sees (it only sees argv).
	guard := func(address string) error { return errors.New("dial guard: address refused") }
	exec := NewHTTPReplayExecutor(guard)
	spec, _ := json.Marshal(map[string]string{"method": "GET", "url": srv.URL})
	_, err := exec("ctx1", []string{"http-replay", string(spec)})
	if err == nil {
		t.Fatal("expected the dial guard to refuse the connection")
	}
}

func TestHTTPReplayExecutorRejectsBadArgv(t *testing.T) {
	exec := NewHTTPReplayExecutor(nil)
	if _, err := exec("ctx1", []string{"not-http-replay"}); err == nil {
		t.Error("expected an error for an unrecognized argv[0]")
	}
	if _, err := exec("ctx1", []string{"http-replay", "not json"}); err == nil {
		t.Error("expected an error for an unparsable spec")
	}
}

var _ capability.Executor = NewHTTPReplayExecutor(nil)
