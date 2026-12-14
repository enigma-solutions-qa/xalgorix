package capability

import (
	"encoding/json"
	"fmt"

	"github.com/xalgord/xalgorix/v4/internal/tools"
)

// AsTool adapts a Capability into the registry's Tool shape. The Execute closure
// runs the full Run() path and marshals the RunResult into tools.Result: the
// findings as JSON Output, and the status + gate decision in Metadata. Success
// is true only when the capability actually ran (found/clean); a refused,
// not-assessable, or errored call reports Success=false with the reason, so the
// agent and the report never read a skipped test as a pass.
func AsTool(c *Capability, ec EngagementCtx, exec Executor) *tools.Tool {
	params := make([]tools.Parameter, 0, len(c.Inputs))
	for _, in := range c.Inputs {
		params = append(params, tools.Parameter{
			Name:        in.Name,
			Description: in.Description,
			Required:    in.Required,
		})
	}
	desc := fmt.Sprintf("%s [effect=%s mode=%s]", c.Description, c.Effect, c.Mode)
	return &tools.Tool{
		Name:        c.ToolName,
		Description: desc,
		Parameters:  params,
		Execute: func(args map[string]string) (tools.Result, error) {
			rr := Run(c, args, ec, exec)
			out, err := json.MarshalIndent(rr.Findings, "", "  ")
			if err != nil {
				return tools.Result{Success: false, Error: err.Error()}, nil
			}
			ran := rr.Status == StatusFound || rr.Status == StatusClean
			res := tools.Result{
				Output:  string(out),
				Success: ran,
				Metadata: map[string]any{
					"capability":  c.ID,
					"status":      string(rr.Status),
					"effect":      c.Effect.String(),
					"mode":        c.Mode.String(),
					"gate":        gateActionName(rr.Decision.Action),
					"gate_reason": rr.Decision.Reason,
					"target":      rr.Decision.Target,
				},
			}
			if !ran {
				res.Error = rr.Decision.Reason
			}
			return res, nil
		},
	}
}

// RegisterProfile registers all capabilities for a profile into the registry and
// returns their tool names. After calling this, the caller hides terminal_execute
// for the engagement (reg.SetSchemaHidden) so the model's only reach into the
// target is through these typed capabilities.
func RegisterProfile(reg *tools.Registry, caps []*Capability, ec EngagementCtx, exec Executor) []string {
	names := make([]string, 0, len(caps))
	for _, c := range caps {
		reg.Register(AsTool(c, ec, exec))
		names = append(names, c.ToolName)
	}
	return names
}

func gateActionName(a GateAction) string {
	switch a {
	case ActAllow:
		return "allow"
	case ActRedirect:
		return "redirect"
	case ActRequireApproval:
		return "require_approval"
	case ActRefuse:
		return "refuse"
	case ActNotAssessable:
		return "not_assessable"
	default:
		return "unknown"
	}
}
