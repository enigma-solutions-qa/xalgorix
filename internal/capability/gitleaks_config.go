package capability

import (
	_ "embed"
	"os"
	"path/filepath"
	"sync"
)

// gitleaksBaselineTOML is the baseline ruleset the secret_scan capability passes
// to gitleaks via --config. The image's gitleaks build reports nothing with its
// embedded defaults, so detection must not depend on them. See
// gitleaks_baseline.toml.
//
//go:embed gitleaks_baseline.toml
var gitleaksBaselineTOML []byte

var (
	gitleaksCfgOnce sync.Once
	gitleaksCfgPath string
	gitleaksCfgErr  error
)

// gitleaksConfigPath materializes the embedded baseline config to a stable temp
// path once per process and returns it. The capability's Adapter references it
// with --config so gitleaks has a working ruleset regardless of the build's
// embedded defaults.
func gitleaksConfigPath() (string, error) {
	gitleaksCfgOnce.Do(func() {
		gitleaksCfgPath = filepath.Join(os.TempDir(), "xalgorix-gitleaks-baseline.toml")
		gitleaksCfgErr = os.WriteFile(gitleaksCfgPath, gitleaksBaselineTOML, 0o644)
	})
	return gitleaksCfgPath, gitleaksCfgErr
}
