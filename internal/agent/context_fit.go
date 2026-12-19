package agent

// Context fit: keep every request inside the window the model really has.
//
// A local server does not reject a prompt that is too long. It drops the front
// of it, which is the system prompt with the scope and safety rules, and
// answers anyway. So the engine has to know the real window, choose a system
// prompt that leaves room to work, keep the conversation inside what is left,
// and stop when the server cut a prompt regardless.
//
// All of this applies only when the real window is known (Ollama). With any
// other provider a.ctxWindow stays 0 and the previous behavior is unchanged.

import (
	"context"
	"errors"
	"fmt"
	"log"
	"math"
	"time"

	"github.com/xalgord/xalgorix/v4/internal/llm"
	"github.com/xalgord/xalgorix/v4/internal/llm/modelcap"
	"github.com/xalgord/xalgorix/v4/internal/scanctx"
)

const (
	// StopReasonContextTooSmall: the instructions and a minimum of working
	// room do not fit the model's window.
	StopReasonContextTooSmall = "context_window_too_small"
	// StopReasonContextTruncated: the server cut a prompt, so the model
	// answered without its full instructions.
	StopReasonContextTruncated = "context_truncated"

	// defaultBytesPerToken is used until the server reports a real count. It is
	// below the measured 3.9-4.2 so that the first estimate errs on the safe side.
	defaultBytesPerToken = 3.6

	systemPromptShareTarget = 0.40 // preferred ceiling for the system prompt
	requestShareLimit       = 0.88 // no request may be estimated above this
	minWorkingShare         = 0.15 // room the conversation needs to be useful
	minWorkingTokens        = 4096
	windowDiscoveryTimeout  = 4 * time.Minute // a cold model load can be slow
)

// prepareContextWindow finds the real window before the prompt is built.
func (a *Agent) prepareContextWindow() {
	a.ctxWindow = 0
	a.bytesPerToken = defaultBytesPerToken
	if a.cfg == nil || a.client == nil || !a.cfg.ContextFit {
		return
	}
	parent := a.ctx
	if parent == nil {
		parent = context.Background()
	}
	ctx, cancel := context.WithTimeout(parent, windowDiscoveryTimeout)
	defer cancel()
	w, err := a.client.DiscoverContextWindow(ctx)
	if err != nil {
		if !errors.Is(err, llm.ErrWindowUnsupported) {
			log.Printf("[context-fit] agent %s: real context window unknown (%v); using the configured %d tokens", a.ID, err, a.cfg.LLMContextWindow)
		}
		return
	}
	a.ctxWindow = w.Tokens
	// An operator may configure less than the model has, never more.
	if c := a.cfg.LLMContextWindow; c > 0 && c < a.ctxWindow {
		a.ctxWindow = c
	}
	log.Printf("[context-fit] agent %s: model %s has a %d-token window (%s); using %d", a.ID, w.Model, w.Tokens, w.Source, a.ctxWindow)

	a.checkModelCompatibility(w.Model)
}

// checkModelCompatibility consults the model-capability registry (slice 5) and
// emits an advisory when the configured model was MEASURED below the bar for an
// autonomous engagement. It never blocks the scan: the registry is optional
// state, an unmeasured or unregistered model is run as before, and any error
// reading it is ignored. The point is an honest, visible warning when a model is
// known (from probe data) to be unreliable at tool-calling / structured output,
// so a weak model's thin results are not mistaken for a clean assessment.
func (a *Agent) checkModelCompatibility(model string) {
	if a.cfg == nil || model == "" {
		return
	}
	reg, err := modelcap.Load(modelcap.DefaultRegistryPath(a.cfg.DataDir))
	if err != nil {
		return // optional state; never fail the scan on a registry read
	}
	prof, known := reg.Get(model)
	if !known || !prof.Measured() {
		return // unmeasured models run as before, silently
	}
	if v := prof.Check(modelcap.DefaultRequirement()); v.Measured && !v.Compatible {
		suggestion := a.suggestFallbackModel(model)
		log.Printf("[model-compat] agent %s: model %s was measured below the bar for autonomous assessment (%v); proceeding, but findings may be unreliable%s",
			a.ID, model, v.Reasons, suggestion)
	}
}

// suggestFallbackModel consults the operator's role roster (if present) for a
// measured-compatible executor model other than the one in use, and returns a
// " — consider <model>" clause for the advisory. It returns the generic clause
// when no roster or no better model is available. Read-only and best-effort.
func (a *Agent) suggestFallbackModel(current string) string {
	if a.cfg == nil {
		return " — consider a more capable model"
	}
	rt, err := modelcap.LoadRoster(modelcap.DefaultRosterPath(a.cfg.DataDir))
	if err != nil {
		return " — consider a more capable model"
	}
	reg, err := modelcap.Load(modelcap.DefaultRegistryPath(a.cfg.DataDir))
	if err != nil {
		return " — consider a more capable model"
	}
	if sel, ok := rt.Select(modelcap.RoleExecutor, reg, map[string]bool{current: true}); ok && sel.Model != "" {
		return " — the roster has a compatible fallback: " + sel.Model
	}
	return " — consider a more capable model"
}

func (a *Agent) estimateTokens(n int) int {
	r := a.bytesPerToken
	if r <= 0 {
		r = defaultBytesPerToken
	}
	return int(float64(n)/r) + 1
}

// buildFittedSystemPrompt builds the system prompt, stepping down through the
// existing shorter forms until it takes an acceptable share of the window:
// as configured, then phase playbooks, then the compact checklist with the
// always-on core. The last form is used even when it is above the target;
// contextTooSmall decides whether the scan can run at all.
func (a *Agent) buildFittedSystemPrompt(targets []string, instruction string, policy scanctx.RequestRatePolicy) string {
	prompt := a.buildSystemPrompt(targets, instruction, policy)
	if a.ctxWindow <= 0 || a.discoveryMode || a.delegatedAgentID != "" {
		return prompt
	}
	limit := int(float64(a.ctxWindow) * systemPromptShareTarget)
	level := "as configured"
	_, discipline := a.singleDisciplineMethodology()
	if a.estimateTokens(len(prompt)) > limit && a.cfg.Checklist != "compact" && a.cfg.Checklist != "professional" && !discipline && !a.systemPromptCoreOnly {
		cfg := *a.cfg
		cfg.PhasePlaybooks = true
		a.cfg = &cfg
		prompt, level = a.buildSystemPrompt(targets, instruction, policy), "phase playbooks"
	}
	if a.estimateTokens(len(prompt)) > limit {
		cfg := *a.cfg
		if cfg.Checklist != "professional" {
			cfg.Checklist = "compact"
		}
		cfg.PhasePlaybooks = false
		cfg.LeanToolSchema = true
		a.cfg = &cfg
		a.registry.SetLeanSchema(true)
		level = "compact checklist"
		// The core text describes the web methodology, so a discipline scan
		// keeps its own phases in every request instead.
		if !discipline {
			a.systemPromptCoreOnly = true
			level += " with always-on core"
		}
		prompt = a.buildSystemPrompt(targets, instruction, policy)
	}
	log.Printf("[context-fit] agent %s: system prompt ~%d of %d tokens (%d%%), %s",
		a.ID, a.estimateTokens(len(prompt)), a.ctxWindow, 100*a.estimateTokens(len(prompt))/a.ctxWindow, level)
	return prompt
}

// contextTooSmall returns the reason a scan cannot start, or "".
func (a *Agent) contextTooSmall() string {
	if a.ctxWindow <= 0 {
		return ""
	}
	size := 0
	for _, m := range a.messages {
		size += messageBytes(m) + perMessageOverheadBytes
	}
	need := a.estimateTokens(size)
	room := max(int(float64(a.ctxWindow)*minWorkingShare), minWorkingTokens)
	if need+room <= int(float64(a.ctxWindow)*requestShareLimit) {
		return ""
	}
	return fmt.Sprintf("the model's context window is %d tokens, but the instructions for this scan need about %d plus %d to work in. Use a model with a larger window, or raise num_ctx for this model in Ollama", a.ctxWindow, need, room)
}

// coreNeededForRoom ends the establishment window early: once the full system
// prompt plus the conversation would trigger compaction, sending the core keeps
// the recent conversation instead of throwing it away.
func (a *Agent) coreNeededForRoom() bool {
	if a.ctxWindow <= 0 || !a.systemPromptCoreOnly || a.coreSystemPrompt == "" {
		return false
	}
	a.sendingCore = false
	return a.requestBytes() > a.compactThresholdBytes()
}

// sentMessageBytes is the size message i has in the next request: after the
// establishment window the always-on core replaces the stored system prompt.
func (a *Agent) sentMessageBytes(i int) int {
	if i == 0 && a.sendingCore && a.coreSystemPrompt != "" && a.messages[0].Role == "system" {
		return len(a.coreSystemPrompt) + perMessageOverheadBytes
	}
	return messageBytes(a.messages[i]) + perMessageOverheadBytes
}

func (a *Agent) requestBytes() int {
	a.msgMu.Lock()
	defer a.msgMu.Unlock()
	n := 0
	for i := range a.messages {
		n += a.sentMessageBytes(i)
	}
	return n
}

// fitRequest guarantees that the next request is estimated inside the window,
// compacting harder each round. It reports false when even the smallest form
// does not fit. The system prompt is never shortened.
func (a *Agent) fitRequest() bool {
	if a.ctxWindow <= 0 {
		return true
	}
	limit := int(float64(a.ctxWindow) * requestShareLimit)
	for _, step := range []struct{ keep, msgBytes int }{{20, maxRecentMsgBytes}, {10, 4000}, {6, 2000}, {2, 1000}} {
		if a.estimateTokens(a.requestBytes()) <= limit {
			return true
		}
		a.compactTo(step.keep, step.msgBytes)
	}
	return a.estimateTokens(a.requestBytes()) <= limit
}

// observePromptUsage learns the real token density from the server's count and
// reports a cut prompt. With an unknown window it does nothing.
func (a *Agent) observePromptUsage(msgs []llm.Message, usage *llm.TokenUsage) error {
	if a.ctxWindow <= 0 || usage == nil || usage.PromptTokens <= 0 {
		return nil
	}
	if sent, cut := llm.PromptLooksTruncated(msgs, usage.PromptTokens); cut {
		return &llm.ContextTruncatedError{SentBytes: sent, PromptTokens: usage.PromptTokens}
	}
	size := 0
	for _, m := range msgs {
		size += messageBytes(m) + perMessageOverheadBytes
	}
	if size >= 4096 {
		a.bytesPerToken = math.Min(math.Max(float64(size)/float64(usage.PromptTokens), 1.5), 4.5)
	}
	return nil
}

// observeVerifierUsage only checks for a cut prompt: the verifier's messages
// must not change the main conversation's token density.
func (a *Agent) observeVerifierUsage(msgs []llm.Message, usage *llm.TokenUsage) error {
	if a.ctxWindow <= 0 || usage == nil {
		return nil
	}
	if sent, cut := llm.PromptLooksTruncated(msgs, usage.PromptTokens); cut {
		return &llm.ContextTruncatedError{SentBytes: sent, PromptTokens: usage.PromptTokens}
	}
	return nil
}

func (a *Agent) stopForContext(reason, detail string) {
	a.stopForHook(HookResult{StopReason: reason, EmitMessage: "Scan stopped: " + detail + ". Saved findings are preserved; this is not a completed assessment."})
}
