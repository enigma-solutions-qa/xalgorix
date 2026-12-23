//go:build !unix

package postex

import (
	"errors"
	"time"
)

// flockDeadline is defined for parity with the unix build; unused here.
const flockDeadline = 5 * time.Second

// ErrLockTimeout mirrors the unix definition so callers compile everywhere.
var ErrLockTimeout = errors.New("postex: timed out acquiring credential-store lock")

// acquireExclusiveFlock is a no-op on platforms without flock. The in-process
// mutex still serializes writers within one process; cross-process locking is a
// POSIX-only guarantee here (the scanner's deployment target is Linux).
func acquireExclusiveFlock(fd int, deadline time.Duration) error { return nil }

// releaseFlock is a no-op on non-unix platforms.
func releaseFlock(fd int) {}
