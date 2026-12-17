package web

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/xalgord/xalgorix/v4/internal/specialist"
)

// fakePath makes PATH hold exactly the named executables.
func fakePath(t *testing.T, bins ...string) string {
	t.Helper()
	dir := t.TempDir()
	for _, b := range bins {
		if err := os.WriteFile(filepath.Join(dir, b), []byte("#!/bin/sh\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", dir)
	return dir
}

func TestResolveToolUsesRealExecutable(t *testing.T) {
	dir := fakePath(t, "setoolkit", "testssl", "impacket-secretsdump", "nmap")
	for label, bin := range map[string]string{
		"set":        "setoolkit",
		"testssl.sh": "testssl",
		"impacket":   "impacket-secretsdump",
		"nmap":       "nmap",
	} {
		got := resolveTool(label)
		if got.Executable != bin || got.Path != filepath.Join(dir, bin) || got.Reason != "" {
			t.Errorf("resolveTool(%q) = %+v, want executable %q", label, got, bin)
		}
	}
}

func TestResolveToolMissingCarriesReason(t *testing.T) {
	// A program that merely shares the label must not satisfy it.
	fakePath(t, "set")
	for label, want := range map[string]string{
		"set":      "setoolkit not found on PATH",
		"nmap":     "nmap not found on PATH",
		"gatttool": "removed from current BlueZ releases",
	} {
		got := resolveTool(label)
		if got.Path != "" || got.Executable != "" || got.Reason != want {
			t.Errorf("resolveTool(%q) = %+v, want missing with reason %q", label, got, want)
		}
	}
}

// Every registry entry is tagged with exactly the disciplines that list it, so
// filtering by tag gives a discipline its own tools and nothing else.
func TestToolsCatalogMatchesDisciplines(t *testing.T) {
	fakePath(t, "nmap")
	cat, err := specialist.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	dto := buildToolsCatalogDTO(cat)
	if dto.Installed != 1 || dto.Missing != dto.Total-1 {
		t.Errorf("counts = %d installed, %d missing of %d; want only nmap installed", dto.Installed, dto.Missing, dto.Total)
	}
	labels := map[string]bool{}
	for _, tool := range dto.Tools {
		labels[tool.Name] = true
		if tool.Installed == (tool.Reason != "") {
			t.Errorf("%s: installed=%v with reason %q", tool.Name, tool.Installed, tool.Reason)
		}
	}
	for _, p := range cat.Profiles {
		var tagged []string
		for _, tool := range dto.Tools {
			if slices.Contains(tool.Disciplines, p.ID) {
				tagged = append(tagged, tool.Name)
			}
		}
		want := slices.Clone(p.RelevantTools)
		slices.Sort(want)
		slices.Sort(tagged)
		if !slices.Equal(tagged, want) {
			t.Errorf("discipline %s: registry gives %v, catalog lists %v", p.ID, tagged, want)
		}
	}
	// A typo or a renamed catalog label would silently disable its mapping.
	for label := range toolExecutables {
		if !labels[label] {
			t.Errorf("toolExecutables has %q, which no discipline lists", label)
		}
	}
	for label := range toolMissingReasons {
		if !labels[label] {
			t.Errorf("toolMissingReasons has %q, which no discipline lists", label)
		}
	}
}

func TestTargetHintsAreDisciplineSpecific(t *testing.T) {
	cat, err := specialist.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]string{}
	for _, p := range buildSpecialistCatalogDTO(cat).Profiles {
		switch p.ID {
		case "A", "C", "D": // web example; adapter pickers
			if p.TargetHint != "" {
				t.Errorf("discipline %s should keep its own launcher text, got hint %q", p.ID, p.TargetHint)
			}
			continue
		}
		if p.TargetHint == "" {
			t.Errorf("discipline %s has no target hint", p.ID)
		}
		if other, dup := seen[p.TargetHint]; dup {
			t.Errorf("disciplines %s and %s share a target hint", other, p.ID)
		}
		seen[p.TargetHint] = p.ID
		if strings.Contains(p.TargetHint, "app.example.com") {
			t.Errorf("discipline %s shows the web example", p.ID)
		}
	}
}
