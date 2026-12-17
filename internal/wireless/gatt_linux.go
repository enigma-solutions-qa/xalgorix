//go:build linux

package wireless

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"os/exec"
	"regexp"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

const (
	gattConnectTimeout = 15 * time.Second // the kernel gives up after about 12
	gattReadTimeout    = 10 * time.Second
	attCID             = 4
	leAddrPublic       = 1
	leAddrRandom       = 2
)

var hciAddrRe = regexp.MustCompile(`BD Address: ((?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2})`)

// RunGATT connects to a BLE device from the given adapter and lists its GATT
// table. The kernel needs the peer's address type, which a MAC does not carry,
// so the likelier type is tried first and the other second.
func RunGATT(ctx context.Context, hci, mac string) (string, error) {
	out, err := exec.CommandContext(ctx, "hciconfig", hci).CombinedOutput()
	m := hciAddrRe.FindSubmatch(out)
	if err != nil || m == nil {
		return "", fmt.Errorf("adapter %s is not available: %s", hci, bytes.TrimSpace(out))
	}
	local, err := btAddr(string(m[1]))
	if err != nil {
		return "", err
	}
	peer, err := btAddr(mac)
	if err != nil {
		return "", err
	}
	types := []uint8{leAddrPublic, leAddrRandom}
	if peer[0]&0xc0 == 0xc0 { // the form of a static random address
		types = []uint8{leAddrRandom, leAddrPublic}
	}
	var tried []string
	for _, t := range types {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		fd, err := dialATT(local, peer, t)
		if err != nil {
			name := "public"
			if t == leAddrRandom {
				name = "random"
			}
			tried = append(tried, fmt.Sprintf("%v as a %s address", err, name))
			continue
		}
		var buf bytes.Buffer
		err = EnumerateGATT(attSocket(fd), &buf)
		unix.Close(fd)
		return buf.String(), err
	}
	return "", fmt.Errorf("no BLE connection to %s: %s", mac, strings.Join(tried, ", "))
}

func btAddr(s string) (a [6]byte, err error) {
	hw, err := net.ParseMAC(s)
	if err != nil || len(hw) != 6 {
		return a, fmt.Errorf("invalid Bluetooth address %q", s)
	}
	copy(a[:], hw)
	return a, nil
}

// dialATT opens an LE L2CAP socket on the fixed ATT channel. No security level
// is requested, so connecting never starts pairing.
func dialATT(local, peer [6]byte, peerType uint8) (int, error) {
	fd, err := unix.Socket(unix.AF_BLUETOOTH, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, unix.BTPROTO_L2CAP)
	if err != nil {
		return -1, fmt.Errorf("opening a Bluetooth socket: %w", err)
	}
	snd := unix.NsecToTimeval(gattConnectTimeout.Nanoseconds())
	rcv := unix.NsecToTimeval(gattReadTimeout.Nanoseconds())
	for _, step := range []func() error{
		func() error { return unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_SNDTIMEO, &snd) },
		func() error { return unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &rcv) },
		func() error { return unix.Bind(fd, &unix.SockaddrL2{CID: attCID, Addr: local, AddrType: leAddrPublic}) },
		func() error { return unix.Connect(fd, &unix.SockaddrL2{CID: attCID, Addr: peer, AddrType: peerType}) },
	} {
		if err := step(); err != nil {
			unix.Close(fd)
			return -1, err
		}
	}
	return fd, nil
}

type attSocket int

func (s attSocket) Read(b []byte) (int, error)  { return unix.Read(int(s), b) }
func (s attSocket) Write(b []byte) (int, error) { return unix.Write(int(s), b) }
