package abi_tests

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"testing"
)

type realityValidateResp struct {
	OK           bool     `json:"ok"`
	Error        string   `json:"error"`
	Xver         uint8    `json:"xver"`
	TargetType   string   `json:"targetType"`
	ServerNames  []string `json:"serverNames"`
	ShortIds     []string `json:"shortIds"`
	MinClientVer [3]uint8 `json:"minClientVer"`
	MaxClientVer [3]uint8 `json:"maxClientVer"`
	MaxTimeDiff  uint64   `json:"maxTimeDiff"`
}

type tlsExtractSNIResp struct {
	OK     bool   `json:"ok"`
	Error  string `json:"error"`
	Status string `json:"status"`
	SNI    string `json:"sni"`
}

func makeValidRawURLKey(t *testing.T) string {
	t.Helper()
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	return base64.RawURLEncoding.EncodeToString(buf)
}

func TestBlock4RealityConfigValidation(t *testing.T) {
	validKey := makeValidRawURLKey(t)

	// Valid config with target, shortIds (empty, short, full, uppercase), versions, maxTimeDiff, xver
	validJSON := `{
		"target": "example.com:443",
		"xver": 1,
		"privateKey": "` + validKey + `",
		"serverNames": ["example.com", ""],
		"shortIds": ["", "ab", "0123456789abcdef", "ABCD"],
		"minClientVer": "1.8.0",
		"maxClientVer": "25.3",
		"maxTimeDiff": 60000
	}`
	var resp realityValidateResp
	if err := json.Unmarshal([]byte(RealityValidateJSON(validJSON)), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if !resp.OK {
		t.Fatalf("expected valid config, got error: %s", resp.Error)
	}
	if resp.Xver != 1 || resp.TargetType != "tcp" || resp.MaxTimeDiff != 60000 {
		t.Fatalf("unexpected fields: %+v", resp)
	}
	if resp.MinClientVer != [3]uint8{1, 8, 0} || resp.MaxClientVer != [3]uint8{25, 3, 0} {
		t.Fatalf("unexpected versions: min=%v max=%v", resp.MinClientVer, resp.MaxClientVer)
	}
	wantShortIds := []string{"0000000000000000", "ab00000000000000", "0123456789abcdef", "abcd000000000000"}
	if len(resp.ShortIds) != len(wantShortIds) {
		t.Fatalf("shortIds len mismatch: got %v, want %v", resp.ShortIds, wantShortIds)
	}
	for i := range wantShortIds {
		if resp.ShortIds[i] != wantShortIds[i] {
			t.Fatalf("shortIds[%d]: got %q, want %q", i, resp.ShortIds[i], wantShortIds[i])
		}
	}

	// Dest alias with numeric port
	destPortJSON := `{
		"dest": 8443,
		"privateKey": "` + validKey + `",
		"serverNames": ["example.com"],
		"shortIds": [""]
	}`
	resp = realityValidateResp{}
	_ = json.Unmarshal([]byte(RealityValidateJSON(destPortJSON)), &resp)
	if !resp.OK || resp.TargetType != "tcp" {
		t.Fatalf("expected dest numeric port valid, got: %+v", resp)
	}

	// Rejection cases matching Go Xray-core transport_security.go
	invalidCases := []struct {
		name string
		json string
	}{
		{
			name: "empty_shortIds",
			json: `{"target":"example.com:443","privateKey":"` + validKey + `","serverNames":["example.com"],"shortIds":[]}`,
		},
		{
			name: "odd_length_shortId",
			json: `{"target":"example.com:443","privateKey":"` + validKey + `","serverNames":["example.com"],"shortIds":["abc"]}`,
		},
		{
			name: "too_long_shortId",
			json: `{"target":"example.com:443","privateKey":"` + validKey + `","serverNames":["example.com"],"shortIds":["0123456789abcdef00"]}`,
		},
		{
			name: "plus_sign_shortId",
			json: `{"target":"example.com:443","privateKey":"` + validKey + `","serverNames":["example.com"],"shortIds":["+a"]}`,
		},
		{
			name: "non_hex_shortId",
			json: `{"target":"example.com:443","privateKey":"` + validKey + `","serverNames":["example.com"],"shortIds":["zz"]}`,
		},
		{
			name: "empty_serverNames",
			json: `{"target":"example.com:443","privateKey":"` + validKey + `","serverNames":[],"shortIds":[""]}`,
		},
		{
			name: "empty_privateKey",
			json: `{"target":"example.com:443","privateKey":"","serverNames":["example.com"],"shortIds":[""]}`,
		},
		{
			name: "short_privateKey",
			json: `{"target":"example.com:443","privateKey":"AAAA","serverNames":["example.com"],"shortIds":[""]}`,
		},
		{
			name: "padded_privateKey",
			json: `{"target":"example.com:443","privateKey":"` + validKey + `=","serverNames":["example.com"],"shortIds":[""]}`,
		},
		{
			name: "xver_too_high",
			json: `{"target":"example.com:443","xver":3,"privateKey":"` + validKey + `","serverNames":["example.com"],"shortIds":[""]}`,
		},
		{
			name: "minClientVer_4_parts",
			json: `{"target":"example.com:443","privateKey":"` + validKey + `","serverNames":["example.com"],"shortIds":[""],"minClientVer":"1.2.3.4"}`,
		},
		{
			name: "minClientVer_overflow",
			json: `{"target":"example.com:443","privateKey":"` + validKey + `","serverNames":["example.com"],"shortIds":[""],"minClientVer":"256.0.0"}`,
		},
		{
			name: "minClientVer_plus_sign",
			json: `{"target":"example.com:443","privateKey":"` + validKey + `","serverNames":["example.com"],"shortIds":[""],"minClientVer":"+1.0.0"}`,
		},
		{
			name: "mldsa65Seed_equals_privateKey",
			json: `{"target":"example.com:443","privateKey":"` + validKey + `","mldsa65Seed":"` + validKey + `","serverNames":["example.com"],"shortIds":[""]}`,
		},
	}

	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			var r realityValidateResp
			if err := json.Unmarshal([]byte(RealityValidateJSON(tc.json)), &r); err != nil {
				t.Fatalf("unmarshal: %v", err)
			}
			if r.OK {
				t.Fatalf("expected error for %s, got OK", tc.name)
			}
		})
	}
}

// buildMinimalClientHello constructs a minimal valid TLS ClientHello record with optional SNI.
func buildMinimalClientHello(sni string) []byte {
	var exts []byte
	if sni != "" {
		// SNI extension (0x0000): list_len(2) + type(1=host_name) + name_len(2) + name
		nameBytes := []byte(sni)
		entryLen := 1 + 2 + len(nameBytes)
		extBody := make([]byte, 2+entryLen)
		binary.BigEndian.PutUint16(extBody[0:2], uint16(entryLen))
		extBody[2] = 0x00 // host_name
		binary.BigEndian.PutUint16(extBody[3:5], uint16(len(nameBytes)))
		copy(extBody[5:], nameBytes)

		extHdr := make([]byte, 4)
		binary.BigEndian.PutUint16(extHdr[0:2], 0x0000) // server_name
		binary.BigEndian.PutUint16(extHdr[2:4], uint16(len(extBody)))
		exts = append(exts, extHdr...)
		exts = append(exts, extBody...)
	}

	// ClientHello body:
	// legacy_version (2) + random (32) + session_id_len (1) + cipher_suites_len (2) + cipher_suite (2)
	// + compression_methods_len (1) + compression (1) + extensions_len (2) + exts
	var body []byte
	body = append(body, 0x03, 0x03)             // TLS 1.2
	body = append(body, make([]byte, 32)...)    // random
	body = append(body, 0x00)                   // session_id len = 0
	body = append(body, 0x00, 0x02, 0x13, 0x01) // 1 cipher suite: TLS_AES_128_GCM_SHA256
	body = append(body, 0x01, 0x00)             // 1 compression method: null
	extLenBuf := make([]byte, 2)
	binary.BigEndian.PutUint16(extLenBuf, uint16(len(exts)))
	body = append(body, extLenBuf...)
	body = append(body, exts...)

	// Handshake header: type=1 (ClientHello), length (3 bytes)
	hs := make([]byte, 4+len(body))
	hs[0] = 0x01
	hs[1] = byte(len(body) >> 16)
	hs[2] = byte(len(body) >> 8)
	hs[3] = byte(len(body))
	copy(hs[4:], body)

	// TLS record header: type=22 (Handshake), version=0x0301, length (2 bytes)
	rec := make([]byte, 5+len(hs))
	rec[0] = 22
	rec[1] = 0x03
	rec[2] = 0x01
	binary.BigEndian.PutUint16(rec[3:5], uint16(len(hs)))
	copy(rec[5:], hs)
	return rec
}

func TestBlock4TlsExtractSNI(t *testing.T) {
	chWithSNI := buildMinimalClientHello("www.example.com")
	chNoSNI := buildMinimalClientHello("")

	cases := []struct {
		name       string
		data       []byte
		wantStatus string
		wantSNI    string
	}{
		{"valid_sni", chWithSNI, "complete", "www.example.com"},
		{"missing_sni", chNoSNI, "complete", ""},
		{"truncated_record", chWithSNI[:len(chWithSNI)/2], "incomplete", ""},
		{"empty_input", nil, "incomplete", ""},
		{"non_tls_http", []byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"), "invalid", ""},
		{"non_tls_garbage", []byte{0x00, 0x01, 0x02, 0x03, 0x04}, "invalid", ""},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var resp tlsExtractSNIResp
			if err := json.Unmarshal([]byte(TlsExtractSNI(tc.data)), &resp); err != nil {
				t.Fatalf("unmarshal: %v", err)
			}
			if !resp.OK {
				t.Fatalf("unexpected error: %s", resp.Error)
			}
			if resp.Status != tc.wantStatus || resp.SNI != tc.wantSNI {
				t.Fatalf("got status=%q sni=%q, want status=%q sni=%q", resp.Status, resp.SNI, tc.wantStatus, tc.wantSNI)
			}
		})
	}
}
