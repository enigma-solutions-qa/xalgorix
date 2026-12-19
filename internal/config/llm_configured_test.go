package config

import "testing"

// The dashboard's status bar reads this through GET /api/version. A local
// provider that needs no key (Ollama) is configured as soon as a model is set.
func TestLLMConfigured(t *testing.T) {
	for _, tc := range []struct {
		name string
		cfg  *Config
		want bool
	}{
		{"nil", nil, false},
		{"no model", &Config{APIKey: "k"}, false},
		{"key and model", &Config{LLM: "gpt-5.6", APIKey: "k"}, true},
		{"stored profile", &Config{LLM: "gpt-5.6", LLMProfile: "work"}, true},
		{"keyless local provider", &Config{LLM: "ollama/some-model"}, true},
		{"provider that needs a key, none set", &Config{LLM: "anthropic/claude-fable-5"}, false},
		{"unknown provider, no key", &Config{LLM: "nosuchprovider/model"}, false},
	} {
		if got := tc.cfg.LLMConfigured(); got != tc.want {
			t.Errorf("%s: LLMConfigured() = %v, want %v", tc.name, got, tc.want)
		}
	}
}
