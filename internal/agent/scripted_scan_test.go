package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xalgord/xalgorix/v4/internal/config"
	"github.com/xalgord/xalgorix/v4/internal/enforce"
	"github.com/xalgord/xalgorix/v4/internal/scanctx"
	"github.com/xalgord/xalgorix/v4/internal/scopeguard"
)

// A scan driven by a scripted model.
//
// runScriptedScan runs the REAL agent loop (Agent.Run) against a local
// OpenAI-style endpoint that answers with a fixed list of tool calls, one per
// model turn, and reports what the scan did with them: every event it emitted,
// how many turns it took, and whether it ended by itself or was still asking
// for more when the script ran out.
//
// Every target in a script is a non-resolvable ".invalid" name (DNS is
// stubbed), the scripts only make calls a gate refuses or that are local, and
// automatic delegation is off, so nothing here sends a packet.

// scriptedCall is one tool call of the scripted model.
type scriptedCall struct {
	tool string
	args map[string]string
}

func scriptFinish(summary string) scriptedCall {
	return scriptedCall{"finish", map[string]string{"summary": summary}}
}

func scriptShell(command string) scriptedCall {
	return scriptedCall{"terminal_execute", map[string]string{"command": command}}
}

func scriptRequest(url string) scriptedCall {
	return scriptedCall{"http_request", map[string]string{"url": url}}
}

// scriptedSpec is the scan a script runs in.
type scriptedSpec struct {
	// specialists and mode are the scan's discipline selection and execution
	// mode, as the web layer passes them. No specialists means a scan the
	// gates do not cover.
	specialists []string
	mode        string
	// enforcement is the scan's authorization context (nil: none attached).
	enforcement *enforce.Enforcement
	// cutover withholds the shell from the specialist scan
	// (XALGORIX_SPECIALIST_HIDE_SHELL=1).
	cutover bool
	// batchExec registers the batch_exec tool (XALGORIX_BATCH_EXEC=1).
	batchExec bool
	// reconMode is the scan's reconnaissance mode ("passive": reconnaissance
	// is passive-only while the testing stays active). Empty leaves it unset.
	reconMode string
	script    []scriptedCall
}

// scriptedScan is what a scripted scan did.
type scriptedScan struct {
	agent *Agent
	// events are the scan's events, in order.
	events []Event
	// asked is how many of the script's calls the model was asked for: the
	// number of model turns the scan took.
	asked int
	// ended is the scan's own terminal event. It is nil when the scan was still
	// running, asking the model for another turn, after the whole script had
	// been answered.
	ended *Event
}

// results are the texts of the scan's tool results, in order: what the model
// was shown for each call (a block message, a refusal, a finish rejection).
func (s scriptedScan) results() []string {
	var out []string
	for _, e := range s.events {
		if e.Type != "tool_result" {
			continue
		}
		text := e.ToolResult.Output
		if e.ToolResult.Error != "" {
			text += "\n" + e.ToolResult.Error
		}
		out = append(out, text)
	}
	return out
}

// resultsContaining counts the tool results that contain substr.
func (s scriptedScan) resultsContaining(substr string) int {
	n := 0
	for _, r := range s.results() {
		if strings.Contains(r, substr) {
			n++
		}
	}
	return n
}

// eventsOfType returns the content of every event of one type.
func (s scriptedScan) eventsOfType(typ string) []string {
	var out []string
	for _, e := range s.events {
		if e.Type == typ {
			out = append(out, e.Content)
		}
	}
	return out
}

func runScriptedScan(t *testing.T, spec scriptedSpec) scriptedScan {
	t.Helper()
	noDNS(t)
	// A script may run a local shell command, and the terminal prepares its
	// environment under HOME: keep that out of the real one.
	t.Setenv("HOME", t.TempDir())

	var asked atomic.Int64
	exhausted := make(chan struct{}, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			return
		}
		var req struct {
			Messages []struct {
				Role string `json:"role"`
			} `json:"messages"`
		}
		_ = json.Unmarshal(body, &req)
		// The turn is the number of tool results the conversation holds: every
		// call, run or refused, is answered with exactly one.
		turn := 0
		for _, m := range req.Messages {
			if m.Role == "tool" {
				turn++
			}
		}
		if turn >= len(spec.script) {
			select {
			case exhausted <- struct{}{}:
			default:
			}
			<-r.Context().Done()
			return
		}
		for {
			cur := asked.Load()
			if int64(turn+1) <= cur || asked.CompareAndSwap(cur, int64(turn+1)) {
				break
			}
		}
		call := spec.script[turn]
		args, _ := json.Marshal(call.args)
		toolCall, _ := json.Marshal(map[string]any{
			"id": fmt.Sprintf("call_%d", turn+1), "type": "function",
			"function": map[string]string{"name": call.tool, "arguments": string(args)},
		})
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"choices":[{"message":{"content":"","tool_calls":[`+string(toolCall)+`]}}],"usage":{"prompt_tokens":10,"completion_tokens":2,"total_tokens":12}}`)
	}))
	t.Cleanup(srv.Close)

	name := "scripted-" + strings.NewReplacer("/", "-", " ", "-").Replace(t.Name())
	sctx := scanctx.New(name, t.TempDir())
	t.Cleanup(sctx.Close)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	cfg := &config.Config{
		LLM: "test-model", APIBase: srv.URL, APIKey: "test-key", NativeToolCalls: true,
		DisableAutoDelegate: true,
		SpecialistHideShell: spec.cutover,
		BatchExec:           spec.batchExec,
	}
	events := make(chan Event, 4096)
	args := []any{sctx, withParentContext(ctx)}
	if len(spec.specialists) > 0 {
		args = append(args, WithSpecialists(spec.specialists, spec.mode))
	}
	if spec.enforcement != nil {
		args = append(args, WithEnforcement(spec.enforcement))
	}
	a := NewAgent(cfg, name, events, scopeguard.Config{BindAddr: "127.0.0.1"}, args...)
	if spec.reconMode != "" {
		a.SetActivityPolicy(spec.reconMode, "active", []string{"victim.invalid"})
	}

	var (
		mu        sync.Mutex
		collected []Event
	)
	drained := make(chan struct{})
	go func() {
		defer close(drained)
		for evt := range events {
			mu.Lock()
			collected = append(collected, evt)
			mu.Unlock()
		}
	}()
	done := make(chan struct{})
	go func() {
		a.Run([]string{"https://victim.invalid"}, "assess the target")
		close(done)
	}()

	endedByItself := false
	select {
	case <-done:
		endedByItself = true
	case <-exhausted:
	case <-time.After(120 * time.Second):
		t.Error("the scan neither ended nor used up its script within two minutes")
	}
	a.Stop()
	cancel()
	select {
	case <-done:
	case <-time.After(30 * time.Second):
		t.Fatal("the agent did not stop")
	}
	close(events)
	<-drained

	out := scriptedScan{agent: a, events: collected, asked: int(asked.Load())}
	if endedByItself {
		for i := len(collected) - 1; i >= 0; i-- {
			if collected[i].Type == "finished" {
				evt := collected[i]
				out.ended = &evt
				break
			}
		}
		if out.ended == nil {
			t.Error("the scan ended by itself without a finished event")
		}
	}
	return out
}
