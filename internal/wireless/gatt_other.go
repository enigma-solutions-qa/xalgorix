//go:build !linux

package wireless

import (
	"context"
	"errors"
)

// RunGATT needs Linux Bluetooth sockets.
func RunGATT(context.Context, string, string) (string, error) {
	return "", errors.New("GATT enumeration is only available on Linux")
}
