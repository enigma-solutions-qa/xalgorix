package web

import (
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/xalgord/xalgorix/v4/internal/specialist"
)

// tools_api.go serves the supported tool inventory to the dashboard's Tool
// Explorer (GET /api/tools). READ-ONLY.
//
// The "supported" set is derived from the relevant_tools lists in the embedded
// A–R specialist catalog (the same catalog S0 serves over /api/specialists), so
// the toolbox stays in step with what each discipline actually uses — no second
// hardcoded list to drift. Each label is resolved to its real executable (see
// tool_resolve.go) and installed/missing is probed with exec.LookPath IN THIS
// CONTAINER, i.e. the real Enigma Security execution
// environment, so the UI reports what the agent would actually find on PATH.
// LookPath only searches PATH; it never executes the tool, so this handler has
// no side effects and runs no external commands.

// toolDTO is one entry in the supported toolbox.
type toolDTO struct {
	Name        string   `json:"name"`
	Installed   bool     `json:"installed"`
	Executable  string   `json:"executable,omitempty"` // binary the label resolved to
	Path        string   `json:"path,omitempty"`
	Reason      string   `json:"reason,omitempty"` // why it is missing; empty when installed
	Disciplines []string `json:"disciplines"`      // specialist ids (A–S) that list this tool
}

// toolsCatalogDTO is the envelope for GET /api/tools.
type toolsCatalogDTO struct {
	GeneratedAt string    `json:"generated_at"`
	Total       int       `json:"total"`
	Installed   int       `json:"installed"`
	Missing     int       `json:"missing"`
	Tools       []toolDTO `json:"tools"`
}

// buildToolsCatalogDTO aggregates every relevant_tools entry across the A–R
// profiles into a unique, PATH-probed tool list (toolName -> set of discipline
// ids). Alphabetical order keeps the response body stable between calls.
func buildToolsCatalogDTO(cat *specialist.Catalog) toolsCatalogDTO {
	byTool := make(map[string]map[string]bool)
	for i := range cat.Profiles {
		p := cat.Profiles[i]
		for _, raw := range p.RelevantTools {
			name := strings.TrimSpace(raw)
			if name == "" {
				continue
			}
			if byTool[name] == nil {
				byTool[name] = make(map[string]bool)
			}
			byTool[name][p.ID] = true
		}
	}

	tools := make([]toolDTO, 0, len(byTool))
	installed := 0
	for name, discSet := range byTool {
		discs := make([]string, 0, len(discSet))
		for d := range discSet {
			discs = append(discs, d)
		}
		sort.Strings(discs)
		res := resolveTool(name)
		if res.Path != "" {
			installed++
		}
		tools = append(tools, toolDTO{
			Name:        name,
			Installed:   res.Path != "",
			Executable:  res.Executable,
			Path:        res.Path,
			Reason:      res.Reason,
			Disciplines: discs,
		})
	}
	sort.Slice(tools, func(i, j int) bool { return tools[i].Name < tools[j].Name })

	return toolsCatalogDTO{
		GeneratedAt: time.Now().UTC().Format(time.RFC3339),
		Total:       len(tools),
		Installed:   installed,
		Missing:     len(tools) - installed,
		Tools:       tools,
	}
}

// handleListTools serves the supported toolbox with installed/missing status
// (GET /api/tools). READ-ONLY; see the file header.
func (s *Server) handleListTools(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONStatus(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	cat, err := specialist.Builtin()
	if err != nil || cat == nil {
		writeJSONStatus(w, http.StatusServiceUnavailable, map[string]string{"error": "specialist catalog not initialized"})
		return
	}
	writeJSONStatus(w, http.StatusOK, buildToolsCatalogDTO(cat))
}
