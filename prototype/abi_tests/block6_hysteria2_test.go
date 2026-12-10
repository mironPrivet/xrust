package abi_tests

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"testing"
)

func goAppendQuicVarint(dst []byte, v uint64) []byte {
	switch {
	case v < 64:
		return append(dst, byte(v))
	case v < 16384:
		return binary.BigEndian.AppendUint16(dst, uint16(v)|0x4000)
	case v < 1073741824:
		return binary.BigEndian.AppendUint32(dst, uint32(v)|0x80000000)
	default:
		return binary.BigEndian.AppendUint64(dst, v|0xc000000000000000)
	}
}

func goEncodeHysteria2TCPRequest(addr string, pad []byte) []byte {
	var out []byte
	out = goAppendQuicVarint(out, 0x401)
	out = goAppendQuicVarint(out, uint64(len(addr)))
	out = append(out, addr...)
	out = goAppendQuicVarint(out, uint64(len(pad)))
	out = append(out, pad...)
	return out
}

func goEncodeHysteria2UDPDatagram(sessionID uint32, packetID uint16, fragID, fragCount uint8, addr string, payload []byte) []byte {
	var out []byte
	out = binary.BigEndian.AppendUint32(out, sessionID)
	out = binary.BigEndian.AppendUint16(out, packetID)
	out = append(out, fragID, fragCount)
	out = goAppendQuicVarint(out, uint64(len(addr)))
	out = append(out, addr...)
	out = append(out, payload...)
	return out
}

type hy2TCPResp struct {
	OK       bool   `json:"ok"`
	Error    string `json:"error"`
	Address  string `json:"address"`
	Consumed int    `json:"consumed"`
	WireHex  string `json:"wireHex"`
}

type hy2UDPResp struct {
	OK           bool   `json:"ok"`
	Error        string `json:"error"`
	Fragments    int    `json:"fragments"`
	FirstWireHex string `json:"firstWireHex"`
	PayloadHex   string `json:"payloadHex"`
}

func TestBlock6Hysteria2TCPFrameParity(t *testing.T) {
	cases := []struct {
		addr string
		pad  string
	}{
		{"example.com:443", "abcdef"},
		{"[2001:db8::1]:8443", ""},
		{"192.0.2.10:80", string(bytes.Repeat([]byte("P"), 128))},
	}

	for _, tc := range cases {
		raw := Hysteria2TCPFrameRoundtrip(tc.addr, tc.pad, nil)
		var resp hy2TCPResp
		if err := json.Unmarshal([]byte(raw), &resp); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		if !resp.OK {
			t.Fatalf("tcp roundtrip failed for %q: %s", tc.addr, resp.Error)
		}
		if resp.Address != tc.addr {
			t.Fatalf("address mismatch: got %q, want %q", resp.Address, tc.addr)
		}

		wantWire := goEncodeHysteria2TCPRequest(tc.addr, []byte(tc.pad))
		wantHex := hex.EncodeToString(wantWire)
		if resp.WireHex != wantHex {
			t.Fatalf("wire mismatch for %q:\ngot:  %s\nwant: %s", tc.addr, resp.WireHex, wantHex)
		}
		if resp.Consumed != len(wantWire) {
			t.Fatalf("consumed mismatch: got %d, want %d", resp.Consumed, len(wantWire))
		}

		// Feed Go-encoded wire directly into Rust decoder.
		rawDec := Hysteria2TCPFrameRoundtrip("", "", wantWire)
		var decResp hy2TCPResp
		if err := json.Unmarshal([]byte(rawDec), &decResp); err != nil {
			t.Fatalf("unmarshal decode: %v", err)
		}
		if !decResp.OK || decResp.Address != tc.addr || decResp.Consumed != len(wantWire) {
			t.Fatalf("rust decode of Go wire failed: %+v", decResp)
		}
	}

	// Invalid frame type (0x402 instead of 0x401) must fail.
	badWire := goAppendQuicVarint(nil, 0x402)
	badWire = goAppendQuicVarint(badWire, 4)
	badWire = append(badWire, "a:80"...)
	badWire = goAppendQuicVarint(badWire, 0)
	var badResp hy2TCPResp
	if err := json.Unmarshal([]byte(Hysteria2TCPFrameRoundtrip("", "", badWire)), &badResp); err != nil {
		t.Fatalf("unmarshal bad: %v", err)
	}
	if badResp.OK {
		t.Fatalf("expected invalid frame type to fail")
	}
}

func TestBlock6Hysteria2UDPFrameParity(t *testing.T) {
	// Single unfragmented datagram.
	payload := []byte("hello-hysteria2-udp")
	raw := Hysteria2UDPFrameRoundtrip(42, 7, "1.1.1.1:53", payload, 1200)
	var resp hy2UDPResp
	if err := json.Unmarshal([]byte(raw), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if !resp.OK {
		t.Fatalf("udp roundtrip failed: %s", resp.Error)
	}
	if resp.Fragments != 1 {
		t.Fatalf("expected 1 fragment, got %d", resp.Fragments)
	}
	wantWire := goEncodeHysteria2UDPDatagram(42, 7, 0, 1, "1.1.1.1:53", payload)
	if resp.FirstWireHex != hex.EncodeToString(wantWire) {
		t.Fatalf("udp wire mismatch:\ngot:  %s\nwant: %s", resp.FirstWireHex, hex.EncodeToString(wantWire))
	}
	if resp.PayloadHex != hex.EncodeToString(payload) {
		t.Fatalf("udp payload mismatch: got %s, want %s", resp.PayloadHex, hex.EncodeToString(payload))
	}

	// Fragmented datagram (3000 bytes with 1200-byte MTU -> 3 fragments).
	big := make([]byte, 3000)
	for i := range big {
		big[i] = byte((i*17 + 3) & 0xff)
	}
	rawBig := Hysteria2UDPFrameRoundtrip(99, 123, "dns.google:53", big, 1200)
	var bigResp hy2UDPResp
	if err := json.Unmarshal([]byte(rawBig), &bigResp); err != nil {
		t.Fatalf("unmarshal big: %v", err)
	}
	if !bigResp.OK {
		t.Fatalf("fragmented udp roundtrip failed: %s", bigResp.Error)
	}
	if bigResp.Fragments != 3 {
		t.Fatalf("expected 3 fragments, got %d", bigResp.Fragments)
	}
	if bigResp.PayloadHex != hex.EncodeToString(big) {
		t.Fatalf("fragmented udp payload mismatch")
	}
}
