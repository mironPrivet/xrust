package abi_tests

import (
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"net"
	"testing"
)

type vlessParseResp struct {
	OK       bool   `json:"ok"`
	Error    string `json:"error"`
	Version  uint8  `json:"version"`
	UUID     string `json:"uuid"`
	Flow     string `json:"flow"`
	SeedHex  string `json:"seedHex"`
	Command  string `json:"command"`
	Host     string `json:"host"`
	Port     uint16 `json:"port"`
	Consumed int    `json:"consumed"`
}

type visionUnpadResp struct {
	OK                   bool   `json:"ok"`
	Error                string `json:"error"`
	OutputHex            string `json:"outputHex"`
	WithinPaddingBuffers bool   `json:"withinPaddingBuffers"`
	DirectCopy           bool   `json:"directCopy"`
	CurrentCommand       uint8  `json:"currentCommand"`
}

func buildVlessRequest(version byte, uuidBytes [16]byte, addons []byte, cmd byte, port uint16, addrType byte, addr []byte) []byte {
	out := make([]byte, 0, 64)
	out = append(out, version)
	out = append(out, uuidBytes[:]...)
	out = append(out, byte(len(addons)))
	out = append(out, addons...)
	out = append(out, cmd)
	if cmd != 3 && cmd != 4 {
		var p [2]byte
		binary.BigEndian.PutUint16(p[:], port)
		out = append(out, p[:]...)
		out = append(out, addrType)
		if addrType == 2 {
			out = append(out, byte(len(addr)))
		}
		out = append(out, addr...)
	}
	return out
}

func TestBlock3VlessParseRequests(t *testing.T) {
	uuidBytes := [16]byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10}
	uuidStr := "01020304-0506-0708-090a-0b0c0d0e0f10"
	visionAddons := append([]byte{0x0a, 0x10}, []byte("xtls-rprx-vision")...)

	cases := []struct {
		name    string
		wire    []byte
		wantOK  bool
		wantCmd string
		wantDst string
		wantPrt uint16
		wantFlw string
	}{
		{
			name:    "TCP IPv4 with Vision addons",
			wire:    buildVlessRequest(0, uuidBytes, visionAddons, 1, 443, 1, net.ParseIP("1.2.3.4").To4()),
			wantOK:  true,
			wantCmd: "tcp",
			wantDst: "1.2.3.4",
			wantPrt: 443,
			wantFlw: "xtls-rprx-vision",
		},
		{
			name:    "UDP Domain with empty addons",
			wire:    buildVlessRequest(0, uuidBytes, nil, 2, 53, 2, []byte("DNS.Google.COM")),
			wantOK:  true,
			wantCmd: "udp",
			wantDst: "dns.google.com",
			wantPrt: 53,
			wantFlw: "",
		},
		{
			name:    "TCP IPv6 with empty addons",
			wire:    buildVlessRequest(0, uuidBytes, nil, 1, 8443, 3, net.ParseIP("2001:db8::1").To16()),
			wantOK:  true,
			wantCmd: "tcp",
			wantDst: "2001:db8::1",
			wantPrt: 8443,
			wantFlw: "",
		},
		{
			name:    "MUX command defaults to v1.mux.cool",
			wire:    buildVlessRequest(0, uuidBytes, nil, 3, 0, 0, nil),
			wantOK:  true,
			wantCmd: "mux",
			wantDst: "v1.mux.cool",
			wantPrt: 0,
			wantFlw: "",
		},
		{
			name:    "RVS command defaults to v1.rvs.cool",
			wire:    buildVlessRequest(0, uuidBytes, nil, 4, 0, 0, nil),
			wantOK:  true,
			wantCmd: "rvs",
			wantDst: "v1.rvs.cool",
			wantPrt: 0,
			wantFlw: "",
		},
		{
			name:   "Invalid version 1 rejected",
			wire:   buildVlessRequest(1, uuidBytes, nil, 1, 443, 1, net.ParseIP("1.2.3.4").To4()),
			wantOK: false,
		},
		{
			name:   "Invalid command 9 rejected",
			wire:   buildVlessRequest(0, uuidBytes, nil, 9, 443, 1, net.ParseIP("1.2.3.4").To4()),
			wantOK: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw := VlessParseRequest(tc.wire)
			var resp vlessParseResp
			if err := json.Unmarshal([]byte(raw), &resp); err != nil {
				t.Fatalf("unmarshal: %v (%s)", err, raw)
			}
			if resp.OK != tc.wantOK {
				t.Fatalf("ok=%v want %v (err=%s)", resp.OK, tc.wantOK, resp.Error)
			}
			if !tc.wantOK {
				return
			}
			if resp.UUID != uuidStr || resp.Command != tc.wantCmd || resp.Host != tc.wantDst || resp.Port != tc.wantPrt || resp.Flow != tc.wantFlw || resp.Consumed != len(tc.wire) {
				t.Fatalf("mismatch: got %+v", resp)
			}
		})
	}
}

func makeVisionBlock(uuidPrefix []byte, cmd byte, content []byte, padLen int) []byte {
	out := make([]byte, 0, len(uuidPrefix)+5+len(content)+padLen)
	out = append(out, uuidPrefix...)
	out = append(out, cmd)
	var lens [4]byte
	binary.BigEndian.PutUint16(lens[0:2], uint16(len(content)))
	binary.BigEndian.PutUint16(lens[2:4], uint16(padLen))
	out = append(out, lens[:]...)
	out = append(out, content...)
	out = append(out, make([]byte, padLen)...)
	return out
}

func runVisionUnpad(t *testing.T, uuidStr string, chunks [][]byte) visionUnpadResp {
	t.Helper()
	hexChunks := make([]string, len(chunks))
	for i, c := range chunks {
		hexChunks[i] = hex.EncodeToString(c)
	}
	b, _ := json.Marshal(hexChunks)
	raw := VisionUnpadRoundtrip(uuidStr, string(b))
	var resp visionUnpadResp
	if err := json.Unmarshal([]byte(raw), &resp); err != nil {
		t.Fatalf("unmarshal: %v (%s)", err, raw)
	}
	if !resp.OK {
		t.Fatalf("vision unpad error: %s", resp.Error)
	}
	return resp
}

func TestBlock3VisionUnpadContinueEndDirectAndFragmented(t *testing.T) {
	uuidBytes := []byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10}
	uuidStr := "01020304-0506-0708-090a-0b0c0d0e0f10"

	t.Run("continue_then_direct_with_raw_tail", func(t *testing.T) {
		b1 := makeVisionBlock(uuidBytes, 0x00, []byte("hello "), 12)
		b2 := makeVisionBlock(nil, 0x02, []byte("world"), 7)
		rawTail := []byte("!direct-raw")

		resp := runVisionUnpad(t, uuidStr, [][]byte{b1, b2, rawTail})
		got, _ := hex.DecodeString(resp.OutputHex)
		if string(got) != "hello world!direct-raw" {
			t.Fatalf("output=%q want %q", string(got), "hello world!direct-raw")
		}
		if resp.WithinPaddingBuffers || !resp.DirectCopy || resp.CurrentCommand != 2 {
			t.Fatalf("unexpected state: %+v", resp)
		}
	})

	t.Run("continue_then_end_fragmented_across_header_and_padding", func(t *testing.T) {
		b1 := makeVisionBlock(uuidBytes, 0x00, []byte("part1-"), 10)
		b2 := makeVisionBlock(nil, 0x01, []byte("part2"), 8)
		stream := append(append([]byte{}, b1...), b2...)

		// First chunk must be >= 21 bytes so UUID prefix matches (matching Go XtlsUnpadding),
		// then fragment the rest into tiny 2-byte slices across header/content/padding boundaries.
		chunks := [][]byte{stream[:21]}
		for i := 21; i < len(stream); i += 2 {
			end := i + 2
			if end > len(stream) {
				end = len(stream)
			}
			chunks = append(chunks, stream[i:end])
		}
		chunks = append(chunks, []byte("-after-end"))

		resp := runVisionUnpad(t, uuidStr, chunks)
		got, _ := hex.DecodeString(resp.OutputHex)
		if string(got) != "part1-part2-after-end" {
			t.Fatalf("output=%q want %q", string(got), "part1-part2-after-end")
		}
		if resp.WithinPaddingBuffers || resp.DirectCopy || resp.CurrentCommand != 1 {
			t.Fatalf("unexpected state: %+v", resp)
		}
	})

	t.Run("mismatched_uuid_passthrough", func(t *testing.T) {
		wrongUUID := []byte{0xff, 0xfe, 0xfd, 0xfc, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10}
		b1 := makeVisionBlock(wrongUUID, 0x01, []byte("plain"), 4)
		resp := runVisionUnpad(t, uuidStr, [][]byte{b1})
		got, _ := hex.DecodeString(resp.OutputHex)
		if string(got) != string(b1) {
			t.Fatalf("expected raw passthrough on UUID mismatch")
		}
	})
}
