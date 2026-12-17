package wireless

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
)

// gatt.go is a minimal, READ-ONLY GATT client for the wireless sidecar. gatttool
// was dropped from BlueZ and bluetoothctl needs a D-Bus the sidecar does not
// have, so the broker speaks the Attribute Protocol (ATT) itself. It sends only
// two requests, Read By Group Type (services) and Read By Type (characteristic
// declarations). It never reads a value, writes, subscribes or pairs.

const (
	// GATTCommand is the name the broker recognises and runs in-process. It is
	// not a program and never reaches a shell.
	GATTCommand = "ble-gatt"
	// GATTComplete ends the output of an enumeration that covered the whole
	// attribute table. Without it the result is partial.
	GATTComplete = "GATT enumeration complete"
)

var gattCommandRe = regexp.MustCompile(`^` + GATTCommand + ` -i (hci\d{1,3}) -b ((?:[0-9A-F]{2}:){5}[0-9A-F]{2})$`)

// IsGATTCommand reports whether cmd asks for the built-in GATT client.
func IsGATTCommand(cmd string) bool {
	return cmd == GATTCommand || strings.HasPrefix(cmd, GATTCommand+" ")
}

// ParseGATTCommand accepts exactly "ble-gatt -i hciN -b AA:BB:CC:DD:EE:FF".
func ParseGATTCommand(cmd string) (hci, mac string, err error) {
	m := gattCommandRe.FindStringSubmatch(cmd)
	if m == nil {
		return "", "", errors.New("usage: " + GATTCommand + " -i hciN -b AA:BB:CC:DD:EE:FF")
	}
	return m[1], m[2], nil
}

// ATT opcodes and codes used here (Bluetooth Core, Vol 3 Part F).
const (
	attErrorRsp         = 0x01
	attMTUReq           = 0x02
	attReadByTypeReq    = 0x08
	attReadByTypeRsp    = 0x09
	attReadByGroupReq   = 0x10
	attReadByGroupRsp   = 0x11
	attErrNotFound      = 0x0A
	attErrNotSupported  = 0x06
	uuidPrimaryService  = 0x2800
	uuidCharacteristic  = 0x2803
	charPropWriteNoResp = 0x04
	charPropWrite       = 0x08
	charPropSignedWrite = 0x40
	// maxATTExchanges stops a peer that never ends its table.
	maxATTExchanges = 2000
)

// EnumerateGATT lists primary services and characteristics over conn, where each
// Read returns one ATT PDU. Output follows gatttool's line format.
func EnumerateGATT(conn io.ReadWriter, w io.Writer) error {
	budget := maxATTExchanges
	err := attWalk(conn, &budget, attReadByGroupReq, uuidPrimaryService, 6, func(e []byte) (uint16, error) {
		uuid, err := attUUID(e[4:])
		if err != nil {
			return 0, err
		}
		end := binary.LittleEndian.Uint16(e[2:])
		fmt.Fprintf(w, "attr handle = 0x%04x, end grp handle = 0x%04x uuid: %s\n", binary.LittleEndian.Uint16(e), end, uuid)
		return end, nil
	})
	if err != nil {
		return fmt.Errorf("listing services: %w", err)
	}
	err = attWalk(conn, &budget, attReadByTypeReq, uuidCharacteristic, 7, func(e []byte) (uint16, error) {
		uuid, err := attUUID(e[5:])
		if err != nil {
			return 0, err
		}
		h := binary.LittleEndian.Uint16(e)
		fmt.Fprintf(w, "handle = 0x%04x, char properties = 0x%02x, char value handle = 0x%04x, uuid = %s\n", h, e[2], binary.LittleEndian.Uint16(e[3:]), uuid)
		return h, nil
	})
	if err != nil {
		return fmt.Errorf("listing characteristics: %w", err)
	}
	_, err = fmt.Fprintln(w, GATTComplete)
	return err
}

// attWalk repeats one ranged request until the peer reports that no attribute is
// left. entry handles one record and returns the last handle it covers.
func attWalk(conn io.ReadWriter, budget *int, op byte, uuid uint16, minEntry int, entry func([]byte) (uint16, error)) error {
	for start := uint16(1); ; {
		req := []byte{op, 0, 0, 0xff, 0xff, 0, 0}
		binary.LittleEndian.PutUint16(req[1:], start)
		binary.LittleEndian.PutUint16(req[5:], uuid)
		rsp, done, err := attExchange(conn, budget, req)
		if err != nil || done {
			return err
		}
		if len(rsp) < 2 || int(rsp[1]) < minEntry || len(rsp) < 2+int(rsp[1]) || (len(rsp)-2)%int(rsp[1]) != 0 {
			return errors.New("malformed response from the device")
		}
		last := start
		for size, body := int(rsp[1]), rsp[2:]; len(body) > 0; body = body[size:] {
			h, err := entry(body[:size])
			if err != nil {
				return err
			}
			if h < last {
				return errors.New("the device returned handles out of order")
			}
			last = h
		}
		if last == 0xffff {
			return nil
		}
		start = last + 1
	}
}

// attExchange sends req and returns the matching response. done is true when the
// peer answered "attribute not found", the normal end of a walk.
func attExchange(conn io.ReadWriter, budget *int, req []byte) (rsp []byte, done bool, err error) {
	if _, err := conn.Write(req); err != nil {
		return nil, false, err
	}
	buf := make([]byte, 517)
	for {
		if *budget--; *budget < 0 {
			return nil, false, errors.New("the device's attribute table did not end")
		}
		n, err := conn.Read(buf)
		if err != nil {
			return nil, false, err
		}
		if n == 0 {
			return nil, false, io.ErrUnexpectedEOF
		}
		pdu := buf[:n]
		switch {
		case pdu[0] == req[0]+1:
			return pdu, false, nil
		case pdu[0] == attErrorRsp && n >= 5 && pdu[1] == req[0]:
			if pdu[4] == attErrNotFound {
				return nil, true, nil
			}
			return nil, false, fmt.Errorf("the device answered with ATT error 0x%02x", pdu[4])
		case pdu[0] == attMTUReq:
			// The peer's own request: keep the default MTU.
			if _, err := conn.Write([]byte{attMTUReq + 1, 23, 0}); err != nil {
				return nil, false, err
			}
		case pdu[0]&0x40 == 0 && pdu[0]%2 == 0 && pdu[0] != 0x1e:
			// Any other request from the peer: we expose no attributes.
			if _, err := conn.Write([]byte{attErrorRsp, pdu[0], 0, 0, attErrNotSupported}); err != nil {
				return nil, false, err
			}
		}
		// Notifications and the like are ignored.
	}
}

func attUUID(b []byte) (string, error) {
	switch len(b) {
	case 2:
		return fmt.Sprintf("0000%04x-0000-1000-8000-00805f9b34fb", binary.LittleEndian.Uint16(b)), nil
	case 16:
		r := make([]byte, 16)
		for i := range b {
			r[15-i] = b[i]
		}
		return fmt.Sprintf("%x-%x-%x-%x-%x", r[0:4], r[4:6], r[6:8], r[8:10], r[10:16]), nil
	}
	return "", fmt.Errorf("unexpected UUID length %d", len(b))
}

var charPropRe = regexp.MustCompile(`char properties = 0x([0-9a-f]{2})`)

// CountGATT counts services, characteristics, and characteristics that declare
// any write property in EnumerateGATT output.
func CountGATT(out string) (services, chars, writable int) {
	for _, l := range strings.Split(out, "\n") {
		if strings.HasPrefix(l, "attr handle") {
			services++
		} else if m := charPropRe.FindStringSubmatch(l); m != nil {
			chars++
			if p, _ := strconv.ParseUint(m[1], 16, 8); p&(charPropWrite|charPropWriteNoResp|charPropSignedWrite) != 0 {
				writable++
			}
		}
	}
	return
}
