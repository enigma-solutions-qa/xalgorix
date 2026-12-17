package engagement

import "strings"

// Template is a reusable engagement preset: a named bundle of disciplines and an
// operating mode an operator can apply to a target set instead of choosing each
// time. It is the automation primitive for repeatable engagements.
type Template struct {
	Name        string   `json:"name"`
	Description string   `json:"description,omitempty"`
	Disciplines []string `json:"disciplines"`
	Mode        string   `json:"mode,omitempty"`
}

// Apply builds a Draft, UNAUTHORIZED engagement from the template for the given
// targets. As everywhere, the result is Draft and must be authorized + activated
// by the operator — a template never carries authorization.
func (t Template) Apply(engagementName string, targets []string) *Engagement {
	return &Engagement{
		Name:        engagementName,
		Scope:       Scope{Targets: append([]string(nil), targets...)},
		Disciplines: append([]string(nil), t.Disciplines...),
		Mode:        t.Mode,
		Status:      StatusDraft,
	}
}

// builtinTemplates are a small, deliberately uncontroversial starter set.
// Operators define their own; these only illustrate the mechanism, so each is a
// mapping no one would dispute rather than an opinionated discipline bundle.
var builtinTemplates = map[string]Template{
	"web-passive": {
		Name:        "web-passive",
		Description: "Read-only web application assessment",
		Disciplines: []string{"A"},
		Mode:        "passive",
	},
	"network": {
		Name:        "network",
		Description: "Network security assessment (operator sets the mode)",
		Disciplines: []string{"B"},
	},
}

// Builtin returns a built-in template by name (case-insensitive) and whether it
// exists.
func Builtin(name string) (Template, bool) {
	t, ok := builtinTemplates[strings.ToLower(strings.TrimSpace(name))]
	return t, ok
}

// BuiltinNames lists the built-in template names.
func BuiltinNames() []string {
	out := make([]string, 0, len(builtinTemplates))
	for n := range builtinTemplates {
		out = append(out, n)
	}
	return out
}
