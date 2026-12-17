package wireless

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

// fakePeer answers each ATT request from a script, keyed by opcode and start
// handle, and records everything it was sent.
type fakePeer struct {
	answers map[[2]byte][][]byte
	queue   [][]byte
	sent    [][]byte
}

func (p *fakePeer) Write(b []byte) (int, error) {
	p.sent = append(p.sent, append([]byte(nil), b...))
	if b[0] == attReadByGroupReq || b[0] == attReadByTypeReq {
		if a, ok := p.answers[[2]byte{b[0], b[1]}]; ok {
			p.queue = append(p.queue, a...)
		} else {
			p.queue = append(p.queue, []byte{attErrorRsp, b[0], b[1], b[2], attErrNotFound})
		}
	}
	return len(b), nil
}

func (p *fakePeer) Read(b []byte) (int, error) {
	if len(p.queue) == 0 {
		return 0, errors.New("read timed out")
	}
	n := copy(b, p.queue[0])
	p.queue = p.queue[1:]
	return n, nil
}

func TestEnumerateGATT(t *testing.T) {
	uuid128 := []byte{15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0}
	p := &fakePeer{answers: map[[2]byte][][]byte{
		{attReadByGroupReq, 1}: {
			{attMTUReq, 0xf7, 0}, // the peer's own request, interleaved
			{0x1b, 3, 0, 1},      // a notification, ignored
			{attReadByGroupRsp, 6, 1, 0, 5, 0, 0x00, 0x18, 6, 0, 9, 0, 0x01, 0x18},
		},
		{attReadByGroupReq, 10}: {append([]byte{attReadByGroupRsp, 20, 10, 0, 0xff, 0xff}, uuid128...)},
		{attReadByTypeReq, 1}:   {{attReadByTypeRsp, 7, 2, 0, 0x02, 3, 0, 0x00, 0x2a, 7, 0, 0x08, 8, 0, 0x05, 0x2a}},
	}}
	var out bytes.Buffer
	if err := EnumerateGATT(p, &out); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"attr handle = 0x0001, end grp handle = 0x0005 uuid: 00001800-0000-1000-8000-00805f9b34fb",
		"end grp handle = 0xffff uuid: 00010203-0405-0607-0809-0a0b0c0d0e0f",
		"handle = 0x0007, char properties = 0x08, char value handle = 0x0008, uuid = 00002a05",
		GATTComplete,
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("missing %q in:\n%s", want, out.String())
		}
	}
	if s, c, w := CountGATT(out.String()); s != 3 || c != 2 || w != 1 {
		t.Errorf("CountGATT = %d, %d, %d; want 3, 2, 1", s, c, w)
	}
	for _, b := range p.sent {
		if b[0] != attReadByGroupReq && b[0] != attReadByTypeReq && b[0] != attMTUReq+1 {
			t.Errorf("sent opcode 0x%02x: the client must stay read-only", b[0])
		}
	}
}

func TestEnumerateGATTRejectsBadPeers(t *testing.T) {
	first := [2]byte{attReadByGroupReq, 1}
	for name, rsp := range map[string][]byte{
		"needs encryption": {attErrorRsp, attReadByGroupReq, 1, 0, 0x05},
		"zero length":      {attReadByGroupRsp, 0, 1, 0},
		"no entries":       {attReadByGroupRsp, 6},
		"truncated":        {attReadByGroupRsp, 6, 1, 0, 5},
		"odd uuid":         {attReadByGroupRsp, 7, 1, 0, 5, 0, 1, 2, 3},
	} {
		var out bytes.Buffer
		if err := EnumerateGATT(&fakePeer{answers: map[[2]byte][][]byte{first: {rsp}}}, &out); err == nil {
			t.Errorf("%s: no error", name)
		}
		if strings.Contains(out.String(), GATTComplete) {
			t.Errorf("%s: reported complete", name)
		}
	}
	if err := EnumerateGATT(&fakePeer{answers: map[[2]byte][][]byte{first: {}}}, &bytes.Buffer{}); err == nil {
		t.Error("silent peer: no error")
	}
}

func TestParseGATTCommand(t *testing.T) {
	if hci, mac, err := ParseGATTCommand("ble-gatt -i hci1 -b AA:BB:CC:DD:EE:FF"); err != nil || hci != "hci1" || mac != "AA:BB:CC:DD:EE:FF" {
		t.Errorf("got %q %q %v", hci, mac, err)
	}
	for _, bad := range []string{"ble-gatt", "ble-gatt -i hci0 -b AA:BB:CC:DD:EE:FF; id", "ble-gatt -i wlan0 -b AA:BB:CC:DD:EE:FF", "ble-gatt -i hci0 -b x\n"} {
		if _, _, err := ParseGATTCommand(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if IsGATTCommand("ble-gattx") || IsSimpleRadioCommand("ble-gatt -i hci0 -b AA:BB:CC:DD:EE:FF") {
		t.Error("ble-gatt must match exactly and never reach the shell path")
	}
}
