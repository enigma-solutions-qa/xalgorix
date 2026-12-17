package agent

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/xalgord/xalgorix/v4/internal/config"
	"github.com/xalgord/xalgorix/v4/internal/llm"
	"github.com/xalgord/xalgorix/v4/internal/scanctx"
	"github.com/xalgord/xalgorix/v4/internal/scopeguard"
)

// silentOllama behaves like the real server: a prompt over its window is cut
// to half the window without an error.
type silentOllama struct {
	mu       sync.Mutex
	declared int // what /api/show reports
	actual   int // what the runner really has
	prompts  []int
	systems  []string
}

func (o *silentOllama) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/api/show":
		_, _ = fmt.Fprintf(w, `{"parameters":"num_ctx %d","model_info":{"q.context_length":262144}}`, o.declared)
	case "/v1/chat/completions":
		raw, _ := io.ReadAll(r.Body)
		var req struct{ Messages []llm.Message }
		_ = json.Unmarshal(raw, &req)
		n := 0
		for _, m := range req.Messages {
			n += len(m.Content)
		}
		tokens := n / 4
		if tokens > o.actual {
			tokens = o.actual / 2
		}
		o.mu.Lock()
		o.prompts = append(o.prompts, n/4)
		o.systems = append(o.systems, req.Messages[0].Content)
		i := len(o.prompts)
		o.mu.Unlock()
		// Each turn adds a large, unique note so that the conversation grows.
		reply := fmt.Sprintf("<function=add_note>\n<parameter=key>n%d</parameter>\n<parameter=value>%s</parameter>\n</function>", i, strings.Repeat(fmt.Sprintf("observation %d on /api/items; ", i), 400))
		b, _ := json.Marshal(map[string]any{
			"choices": []any{map[string]any{"message": map[string]string{"role": "assistant", "content": reply}}},
			"usage":   map[string]int{"prompt_tokens": tokens, "completion_tokens": 10, "total_tokens": tokens + 10},
		})
		_, _ = w.Write(b)
	default:
		http.NotFound(w, r)
	}
}

func runAgainst(t *testing.T, o *silentOllama, mod func(*config.Config), maxCalls int) (*Agent, Event) {
	t.Helper()
	srv := httptest.NewServer(o)
	t.Cleanup(srv.Close)
	cfg := *config.Get()
	cfg.LLM, cfg.APIBase, cfg.OllamaCompatible = "ollama/pentest", srv.URL+"/v1", true
	cfg.ContextFit, cfg.LLMContextWindow, cfg.DisableAutoDelegate = true, 128000, true
	cfg.RateLimitRPS = 0
	if mod != nil {
		mod(&cfg)
	}
	events := make(chan Event, 4096)
	a := NewAgent(&cfg, "root", events, scopeguard.Config{BindAddr: "127.0.0.1", Port: 9137}, scanctx.New("fit-"+t.Name(), t.TempDir()))
	done := make(chan struct{})
	go func() { a.Run([]string{"https://example.invalid"}, "authorized assessment"); close(done) }()
	deadline := time.After(90 * time.Second)
	var finished Event
	for {
		select {
		case e := <-events:
			if e.Type == "finished" {
				finished = e
			}
			o.mu.Lock()
			n := len(o.prompts)
			o.mu.Unlock()
			if maxCalls > 0 && n >= maxCalls {
				a.Stop()
			}
		case <-done:
			for len(events) > 0 {
				if e := <-events; e.Type == "finished" {
					finished = e
				}
			}
			return a, finished
		case <-deadline:
			a.Stop()
			t.Fatal("scan did not end")
		}
	}
}

func TestContextFitKeepsEveryRequestInsideTheWindow(t *testing.T) {
	const window = 65536
	o := &silentOllama{declared: window, actual: window}
	a, end := runAgainst(t, o, nil, 40)
	if end.AbortReason == StopReasonContextTruncated || end.AbortReason == StopReasonContextTooSmall {
		t.Fatalf("stopped with %q: %s", end.AbortReason, end.Content)
	}
	if len(o.prompts) < 20 {
		t.Fatalf("only %d model calls; the test must exercise compaction", len(o.prompts))
	}
	if a.compactionCount == 0 {
		t.Fatal("conversation never compacted")
	}
	for i, n := range o.prompts {
		if n > window*90/100 {
			t.Errorf("call %d sent %d tokens, above 90%% of %d", i, n, window)
		}
		if !strings.Contains(o.systems[i], "TARGET SCOPE — HARD RULE") {
			t.Errorf("call %d lost the scope rule", i)
		}
	}
	recs := a.scanCtx.Tokens.Records()
	if recs[0].ContextWindow != window {
		t.Errorf("window not recorded: %+v", recs[0])
	}
}

func TestContextFitStopsWhenServerCutsThePrompt(t *testing.T) {
	// The server claims 65,536 but the model was loaded with 16,384.
	o := &silentOllama{declared: 65536, actual: 16384}
	_, end := runAgainst(t, o, nil, 0)
	if !end.Aborted || end.AbortReason != StopReasonContextTruncated {
		t.Fatalf("got %+v, want a %s abort", end, StopReasonContextTruncated)
	}
	if len(o.prompts) != 1 {
		t.Fatalf("agent kept going after a cut prompt: %d calls", len(o.prompts))
	}
}

func TestContextFitRefusesAWindowThatCannotHoldTheInstructions(t *testing.T) {
	o := &silentOllama{declared: 4096, actual: 4096}
	_, end := runAgainst(t, o, nil, 0)
	if end.AbortReason != StopReasonContextTooSmall || !strings.Contains(end.Content, "4096") {
		t.Fatalf("got %+v", end)
	}
	if len(o.prompts) != 0 {
		t.Fatalf("the model was called %d times", len(o.prompts))
	}
}

func TestContextFitOffKeepsConfiguredPrompt(t *testing.T) {
	o := &silentOllama{declared: 65536, actual: 1 << 20}
	a, _ := runAgainst(t, o, func(c *config.Config) { c.ContextFit = false }, 2)
	if a.ctxWindow != 0 || a.cfg.Checklist != "full" || a.systemPromptCoreOnly {
		t.Fatalf("context fit acted while switched off: window=%d checklist=%s", a.ctxWindow, a.cfg.Checklist)
	}
}

func TestContextFitLeavesLargeWindowsAlone(t *testing.T) {
	a := playbookTestAgent(t, &config.Config{Checklist: "full"})
	a.ctxWindow, a.bytesPerToken = 1_000_000, defaultBytesPerToken
	full := a.buildSystemPrompt([]string{"https://example.test"}, "", playbookTestPolicy)
	if got := a.buildFittedSystemPrompt([]string{"https://example.test"}, "", playbookTestPolicy); got != full {
		t.Fatal("prompt changed although it already fits")
	}
}

func TestFitRequestNeverShortensTheSystemPrompt(t *testing.T) {
	a := newAgentForPruneTest(nil)
	a.scanCtx = scanctx.New("fit-request", t.TempDir())
	a.ctxWindow, a.bytesPerToken = 20_000, 4
	system := strings.Repeat("scope rule. ", 2000)
	a.messages = []llm.Message{{Role: "system", Content: system}}
	for i := 0; i < 30; i++ {
		a.messages = append(a.messages, llm.Message{Role: "user", Content: strings.Repeat("output ", 1500)})
	}
	if !a.fitRequest() {
		t.Fatal("request did not fit after compaction")
	}
	if a.messages[0].Content != system {
		t.Fatal("system prompt was changed")
	}
	a.ctxWindow = 5_000
	if a.fitRequest() {
		t.Fatal("a system prompt larger than the window was reported as fitting")
	}
	if a.messages[0].Content != system {
		t.Fatal("system prompt was cut to make it fit")
	}
}

func TestCoreReplacesFullPromptWhenTheConversationNeedsTheRoom(t *testing.T) {
	a := newAgentForPruneTest(nil)
	a.cfg = &config.Config{ContextCompactTokens: -1, ContextCompactRatio: 0.75}
	a.ctxWindow, a.bytesPerToken = 1000, 4
	a.systemPromptCoreOnly, a.coreSystemPrompt = true, "core"
	a.messages = []llm.Message{{Role: "system", Content: strings.Repeat("x", 2000)}, {Role: "user", Content: "go"}}
	if a.coreNeededForRoom() {
		t.Fatal("core sent although the full prompt still fits")
	}
	a.messages = append(a.messages, llm.Message{Role: "user", Content: strings.Repeat("y", 1200)})
	if !a.coreNeededForRoom() {
		t.Fatal("full prompt kept although it would force a compaction")
	}
}
