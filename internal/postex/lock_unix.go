//go:build unix

package postex

import (
	"errors"
	"fmt"
	"syscall"
	"time"
)

// flockDeadline bounds how long a mutation waits for the sentinel lock before
// giving up, so a stuck or crashed peer cannot wedge a caller forever.
const flockDeadline = 5 * time.Second

// ErrLockTimeout is returned when the sentinel lock cannot be acquired within
// flockDeadline.
var ErrLockTimeout = errors.New("postex: timed out acquiring credential-store lock")

// acquireExclusiveFlock issues a non-blocking LOCK_EX in a poll loop with
// exponential backoff (capped at 100ms) until the lock is held or the deadline
// elapses. On timeout it returns ErrLockTimeout; any other errno is wrapped.
//
// This mirrors internal/auth.acquireExclusiveFlock: both stores live under
// ~/.xalgorix/data and may be written by more than one process (dashboard,
// CLI, a resumed scan), so the sentinel flock is what keeps a concurrent
// read-modify-write from losing another process's record.
func acquireExclusiveFlock(fd int, deadline time.Duration) error {
	end := time.Now().Add(deadline)
	backoff := 5 * time.Millisecond
	for {
		err := syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return nil
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) {
			return fmt.Errorf("postex: flock: %w", err)
		}
		if !time.Now().Before(end) {
			return ErrLockTimeout
		}
		time.Sleep(backoff)
		if backoff < 100*time.Millisecond {
			backoff *= 2
		}
	}
}

// releaseFlock drops the lock held on fd.
func releaseFlock(fd int) { _ = syscall.Flock(fd, syscall.LOCK_UN) }
