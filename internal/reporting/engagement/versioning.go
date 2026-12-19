package engagement

import (
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Report versioning: a re-run produces a NEW version rather than silently
// overwriting history. WriteFiles already stamps every artifact with its
// version (…-v<N>.{json,html,pdf}); these helpers let a caller discover the
// versions already on disk and pick the next one.

var versionFileRE = regexp.MustCompile(`^engagement-(.+)-v(\d+)\.json$`)

// VersionsOnDisk returns, sorted ascending, the engagement-report versions
// already written for engID in dir (matched on the JSON artifact). A missing
// directory yields no versions and no error.
func VersionsOnDisk(dir, engID string) []int {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	want := sanitizeID(engID)
	var versions []int
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		m := versionFileRE.FindStringSubmatch(e.Name())
		if m == nil {
			continue
		}
		if !strings.EqualFold(m[1], want) {
			continue
		}
		if n, err := strconv.Atoi(m[2]); err == nil && n > 0 {
			versions = append(versions, n)
		}
	}
	sort.Ints(versions)
	return versions
}

// NextVersion returns the version to use for a fresh build of engID in dir:
// one past the highest already present, or 1 when none exist. This is how an
// updated assessment gets a new version instead of clobbering the prior one.
func NextVersion(dir, engID string) int {
	v := VersionsOnDisk(dir, engID)
	if len(v) == 0 {
		return 1
	}
	return v[len(v)-1] + 1
}

// BuildNext builds the deliverables for in at the next unused version for its
// engagement in dir (overriding in.Version). The returned Result is NOT yet
// written; pass it to WriteFiles(dir) to persist. This keeps historical
// versions intact.
func BuildNext(dir string, in Input) (Result, error) {
	in.Version = NextVersion(dir, firstNonEmpty(in.EngagementID, in.Scan.ID))
	return Build(in)
}
