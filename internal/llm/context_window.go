package llm

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

// ErrWindowUnsupported is returned by DiscoverContextWindow when the endpoint
// offers no way to ask for the window (anything that is not Ollama).
var ErrWindowUnsupported = errors.New("context window discovery is not supported by this provider")

// ContextWindow is the number of tokens the server really accepts for a model.
type ContextWindow struct {
	Model  string
	Tokens int
	// Source says where the number came from: "modelfile" (the model pins
	// num_ctx) or "loaded" (the server default the model was loaded with).
	Source string
}

// ContextTruncatedError reports that the server processed far fewer prompt
// tokens than were sent: it cut the prompt, normally dropping the system
// message, and answered anyway.
type ContextTruncatedError struct {
	SentBytes    int
	PromptTokens int
}

func (e *ContextTruncatedError) Error() string {
	return fmt.Sprintf("the model server cut the prompt: %d bytes were sent but only %d tokens were processed", e.SentBytes, e.PromptTokens)
}

const (
	// truncationMinBytes keeps short prompts out of the check: their chat
	// template and tokenizer overhead makes bytes-per-token meaningless.
	truncationMinBytes = 16_000
	// truncationBytesPerToken is the density above which a prompt cannot have
	// been processed whole. Scan prompts measure 3.9-4.2 bytes per token.
	// Ollama keeps about half a window when it cuts, so a cut prompt measures at
	// least twice the natural density.
	truncationBytesPerToken = 7.0
)

// PromptLooksTruncated reports whether promptTokens is implausibly low for the
// messages that were sent. Runs of one repeated byte tokenize far more densely
// than text, so they are collapsed before measuring.
func PromptLooksTruncated(messages []Message, promptTokens int) (int, bool) {
	if promptTokens <= 0 {
		return 0, false
	}
	sent := 0
	for _, m := range messages {
		sent += denseBytes(m.Content)
		for _, tc := range m.ToolCalls {
			sent += denseBytes(tc.Function.Arguments)
		}
	}
	if sent < truncationMinBytes {
		return sent, false
	}
	return sent, float64(sent)/float64(promptTokens) > truncationBytesPerToken
}

func denseBytes(s string) int {
	n, run := 0, 0
	for i := 0; i < len(s); i++ {
		if i > 0 && s[i] == s[i-1] {
			run++
		} else {
			run = 0
		}
		if run < 4 {
			n++
		}
	}
	return n
}

// DiscoverContextWindow asks the server for the window this client's model
// really runs with. A model that does not pin num_ctx runs with the server's
// default, which can be as small as 4,096 tokens whatever the model supports,
// and that value is visible only once the model is loaded.
func (c *Client) DiscoverContextWindow(ctx context.Context) (ContextWindow, error) {
	ep, err := c.resolveRequestEndpoint(ctx)
	if err != nil {
		return ContextWindow{}, err
	}
	if !c.usesOllamaAPI(ep.URL) {
		return ContextWindow{}, ErrWindowUnsupported
	}
	base, err := ollamaNativeBase(ep.URL)
	if err != nil {
		return ContextWindow{}, err
	}

	var show struct {
		Parameters string                     `json:"parameters"`
		ModelInfo  map[string]json.RawMessage `json:"model_info"`
	}
	if err := c.ollamaCall(ctx, ep, http.MethodPost, base+"/api/show", map[string]any{"model": ep.Model}, &show); err != nil {
		return ContextWindow{}, err
	}
	trained := 0
	for k, raw := range show.ModelInfo {
		if strings.HasSuffix(k, ".context_length") {
			_ = json.Unmarshal(raw, &trained)
		}
	}
	if n := modelfileNumCtx(show.Parameters); n > 0 {
		if trained > 0 && trained < n {
			n = trained
		}
		return ContextWindow{Model: ep.Model, Tokens: n, Source: "modelfile"}, nil
	}

	if n, err := c.ollamaLoadedWindow(ctx, ep, base); err != nil {
		return ContextWindow{}, err
	} else if n > 0 {
		return ContextWindow{Model: ep.Model, Tokens: n, Source: "loaded"}, nil
	}
	// Load the model without generating: the scan is about to load it anyway.
	if err := c.ollamaCall(ctx, ep, http.MethodPost, base+"/api/generate", map[string]any{"model": ep.Model, "stream": false}, nil); err != nil {
		return ContextWindow{}, err
	}
	n, err := c.ollamaLoadedWindow(ctx, ep, base)
	if err != nil {
		return ContextWindow{}, err
	}
	if n <= 0 {
		return ContextWindow{}, fmt.Errorf("ollama did not report a context window for %q", ep.Model)
	}
	return ContextWindow{Model: ep.Model, Tokens: n, Source: "loaded"}, nil
}

func (c *Client) ollamaLoadedWindow(ctx context.Context, ep Endpoint, base string) (int, error) {
	var ps struct {
		Models []struct {
			Name          string `json:"name"`
			ContextLength int    `json:"context_length"`
		} `json:"models"`
	}
	if err := c.ollamaCall(ctx, ep, http.MethodGet, base+"/api/ps", nil, &ps); err != nil {
		return 0, err
	}
	for _, m := range ps.Models {
		if ollamaTag(m.Name) == ollamaTag(ep.Model) {
			return m.ContextLength, nil
		}
	}
	return 0, nil
}

func (c *Client) ollamaCall(ctx context.Context, ep Endpoint, method, target string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, target, body)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	applyAuthHeaders(req, ep)
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("ollama %s returned HTTP %d", req.URL.Path, resp.StatusCode)
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(raw, out)
}

func ollamaTag(model string) string {
	model = strings.ToLower(strings.TrimSpace(model))
	if !strings.Contains(model[strings.LastIndex(model, "/")+1:], ":") {
		model += ":latest"
	}
	return model
}

func modelfileNumCtx(parameters string) int {
	for _, line := range strings.Split(parameters, "\n") {
		f := strings.Fields(line)
		if len(f) == 2 && f[0] == "num_ctx" {
			if n, err := strconv.Atoi(f[1]); err == nil {
				return n
			}
		}
	}
	return 0
}

// ollamaNativeBase turns the OpenAI-compatible chat URL into the server root.
func ollamaNativeBase(chatURL string) (string, error) {
	u, err := url.Parse(chatURL)
	if err != nil || u.Host == "" {
		return "", fmt.Errorf("cannot derive the Ollama address from the configured endpoint")
	}
	path := u.Path
	if i := strings.LastIndex(path, "/v1"); i >= 0 {
		path = path[:i]
	} else {
		path = strings.TrimSuffix(path, "/chat/completions")
	}
	u.Path, u.RawQuery, u.Fragment = strings.TrimRight(path, "/"), "", ""
	return u.String(), nil
}
