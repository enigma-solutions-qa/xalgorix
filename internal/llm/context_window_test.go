package llm

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/xalgord/xalgorix/v4/internal/config"
)

type fakeOllama struct {
	params      string
	trained     int
	defaultCtx  int
	loaded      bool
	missing     bool
	loadedCalls int
}

func (f *fakeOllama) start(t *testing.T) *Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/show":
			if f.missing {
				http.Error(w, `{"error":"model not found"}`, http.StatusNotFound)
				return
			}
			_, _ = fmt.Fprintf(w, `{"parameters":%q,"model_info":{"qwen.context_length":%d}}`, f.params, f.trained)
		case "/api/ps":
			if !f.loaded {
				_, _ = fmt.Fprint(w, `{"models":[]}`)
				return
			}
			_, _ = fmt.Fprintf(w, `{"models":[{"name":"other:latest","context_length":99},{"name":"pentest:latest","context_length":%d}]}`, f.defaultCtx)
		case "/api/generate":
			f.loaded = true
			f.loadedCalls++
			_, _ = fmt.Fprint(w, `{}`)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return NewClient(&config.Config{LLM: "ollama/pentest", APIBase: srv.URL + "/v1", OllamaCompatible: true})
}

func TestDiscoverContextWindow(t *testing.T) {
	for name, tc := range map[string]struct {
		srv    fakeOllama
		want   int
		source string
		loads  int
	}{
		"pinned num_ctx":                    {fakeOllama{params: "temperature 0.2\nnum_ctx                        65536", trained: 262144}, 65536, "modelfile", 0},
		"pinned above what the model has":   {fakeOllama{params: "num_ctx 65536", trained: 32768}, 32768, "modelfile", 0},
		"server default, already loaded":    {fakeOllama{trained: 40960, defaultCtx: 4096, loaded: true}, 4096, "loaded", 0},
		"server default, not loaded: loads": {fakeOllama{trained: 40960, defaultCtx: 4096}, 4096, "loaded", 1},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := tc.srv.start(t).DiscoverContextWindow(context.Background())
			if err != nil || got.Tokens != tc.want || got.Source != tc.source || tc.srv.loadedCalls != tc.loads {
				t.Fatalf("got %+v err=%v loads=%d, want %d from %s with %d loads", got, err, tc.srv.loadedCalls, tc.want, tc.source, tc.loads)
			}
		})
	}
}

func TestDiscoverContextWindowFailures(t *testing.T) {
	if _, err := (&fakeOllama{missing: true}).start(t).DiscoverContextWindow(context.Background()); err == nil {
		t.Fatal("unknown model must be an error, not a guessed window")
	}
	down := NewClient(&config.Config{LLM: "ollama/pentest", APIBase: "http://127.0.0.1:1/v1", OllamaCompatible: true})
	if _, err := down.DiscoverContextWindow(context.Background()); err == nil || errors.Is(err, ErrWindowUnsupported) {
		t.Fatalf("unreachable Ollama: got %v", err)
	}
	hosted := NewClient(&config.Config{LLM: "openai/gpt-x", APIKey: "k"})
	if _, err := hosted.DiscoverContextWindow(context.Background()); !errors.Is(err, ErrWindowUnsupported) {
		t.Fatalf("hosted provider: got %v", err)
	}
}

func TestPromptLooksTruncated(t *testing.T) {
	text := strings.Repeat("GET /api/items?id=7 returned 200 with a JSON body. ", 4000) // ~200 KB
	msg := []Message{{Role: "system", Content: text}}
	for name, tc := range map[string]struct {
		msgs   []Message
		tokens int
		want   bool
	}{
		"natural density":      {msg, 50_000, false},
		"cut to half of 4096":  {msg, 2_050, true},
		"cut to half of 16384": {msg, 8_194, true},
		"cut to half of 32768": {msg, 16_386, true},
		"no count reported":    {msg, 0, false},
		"short prompt":         {[]Message{{Role: "user", Content: "hello"}}, 1, false},
		"long run of one byte": {[]Message{{Role: "user", Content: strings.Repeat("A", 200_000)}}, 4_000, false},
	} {
		if _, got := PromptLooksTruncated(tc.msgs, tc.tokens); got != tc.want {
			t.Errorf("%s: got %v want %v", name, got, tc.want)
		}
	}
}
