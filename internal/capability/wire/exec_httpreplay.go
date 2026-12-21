package wire

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/xalgord/xalgorix/v4/internal/capability"
	"github.com/xalgord/xalgorix/v4/internal/tools"
	"github.com/xalgord/xalgorix/v4/internal/tools/httpclient"
)

// httpReplaySpec is the ONLY shape web.replay_poc's Adapter ever emits: a
// method and a URL, nothing else (see capability.replayPoCArgv's own comment
// for why no header or body is carried). It travels as argv[1] because the
// capability.Executor contract is argv-shaped; no shell is involved here —
// this executor never touches terminal.ExecuteCommandForContext.
type httpReplaySpec struct {
	Method string `json:"method"`
	URL    string `json:"url"`
}

// NewHTTPReplayExecutor returns a capability.Executor that performs ONE real
// HTTP request via httpclient.SendRaw (the same scope-agnostic request path
// internal/agent/probe_hypothesis.go already uses for live-target traffic) —
// never a shell, never curl, so there is no shell-injection surface here at
// all. guard, when non-nil, is consulted for every direct connection after
// DNS resolution — defense in depth on top of the capability gate's own
// scope check, which has already run (via capability.Decide) before this
// executor is ever reached.
func NewHTTPReplayExecutor(guard tools.DialGuard) capability.Executor {
	return func(contextID string, argv []string) (capability.ExecResult, error) {
		if len(argv) != 2 || argv[0] != "http-replay" {
			return capability.ExecResult{}, fmt.Errorf("http-replay executor: unexpected argv shape")
		}
		var spec httpReplaySpec
		if err := json.Unmarshal([]byte(argv[1]), &spec); err != nil {
			return capability.ExecResult{}, fmt.Errorf("http-replay executor: bad spec: %w", err)
		}
		resp, err := httpclient.SendRaw(httpclient.RawRequest{
			Method: spec.Method,
			URL:    spec.URL,
			// Redirects are never followed automatically: a 3xx is itself
			// a meaningful, reportable response for a replayed PoC, and
			// following it could silently send the request somewhere the
			// gate never scope-checked.
			FollowRedirects: false,
			TimeoutSec:      20,
			DialGuard:       guard,
		})
		if err != nil {
			return capability.ExecResult{}, err
		}
		return capability.ExecResult{Output: renderResponse(resp), ExitCode: 0}, nil
	}
}

// renderResponse turns the structured RawResponse into the plain-text
// excerpt web.replay_poc's Normalize (and the operator reading the finding's
// evidence) consumes: a status line, headers, a blank line, then the body.
func renderResponse(resp *httpclient.RawResponse) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s\n", resp.Proto, resp.Status)
	for k, vs := range resp.Header {
		for _, v := range vs {
			fmt.Fprintf(&b, "%s: %s\n", k, v)
		}
	}
	b.WriteString("\n")
	b.Write(resp.Body)
	if resp.Truncated {
		b.WriteString("\n... (truncated)")
	}
	return b.String()
}
