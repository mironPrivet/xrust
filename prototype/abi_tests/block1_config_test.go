package abi_tests

import (
	"encoding/json"
	"runtime"
	"testing"
)

type policyLevelResult struct {
	Handshake         uint64 `json:"handshake"`
	ConnIdle          uint64 `json:"connIdle"`
	UplinkOnly        uint64 `json:"uplinkOnly"`
	DownlinkOnly      uint64 `json:"downlinkOnly"`
	BufferSize        int32  `json:"bufferSize"`
	StatsUserUplink   bool   `json:"statsUserUplink"`
	StatsUserDownlink bool   `json:"statsUserDownlink"`
	StatsUserOnline   bool   `json:"statsUserOnline"`
}

type policySystemResult struct {
	StatsInboundUplink    bool `json:"statsInboundUplink"`
	StatsInboundDownlink  bool `json:"statsInboundDownlink"`
	StatsOutboundUplink   bool `json:"statsOutboundUplink"`
	StatsOutboundDownlink bool `json:"statsOutboundDownlink"`
}

type policyResponse struct {
	OK     bool               `json:"ok"`
	Error  string             `json:"error"`
	Level  policyLevelResult  `json:"level"`
	System policySystemResult `json:"system"`
}

type happyEyeballsResult struct {
	PrioritizeIPv6   bool   `json:"prioritizeIPv6"`
	TryDelayMs       uint64 `json:"tryDelayMs"`
	Interleave       uint32 `json:"interleave"`
	MaxConcurrentTry uint32 `json:"maxConcurrentTry"`
}

type sockoptResponse struct {
	OK                   bool                `json:"ok"`
	Error                string              `json:"error"`
	Mark                 int32               `json:"mark"`
	TFO                  int32               `json:"tfo"`
	TProxy               string              `json:"tproxy"`
	DomainStrategy       string              `json:"domainStrategy"`
	DialerProxy          string              `json:"dialerProxy"`
	TCPKeepAliveInterval int32               `json:"tcpKeepAliveInterval"`
	TCPKeepAliveIdle     int32               `json:"tcpKeepAliveIdle"`
	TCPCongestion        string              `json:"tcpCongestion"`
	TCPWindowClamp       int32               `json:"tcpWindowClamp"`
	TCPMaxSeg            int32               `json:"tcpMaxSeg"`
	Penetrate            bool                `json:"penetrate"`
	TCPUserTimeout       int32               `json:"tcpUserTimeout"`
	V6Only               bool                `json:"v6only"`
	Interface            string              `json:"interface"`
	TCPMptcp             bool                `json:"tcpMptcp"`
	AddressPortStrategy  string              `json:"addressPortStrategy"`
	AcceptProxyProtocol  bool                `json:"acceptProxyProtocol"`
	TrustedXForwardedFor []string            `json:"trustedXForwardedFor"`
	HappyEyeballs        happyEyeballsResult `json:"happyEyeballs"`
}

type tlsValidateResponse struct {
	OK                      bool   `json:"ok"`
	Error                   string `json:"error"`
	EnableSessionResumption bool   `json:"enableSessionResumption"`
	UseSystemCA             bool   `json:"useSystemCA"`
	RejectUnknownSni        bool   `json:"rejectUnknownSni"`
}

func expectedDefaultBufferSize() int32 {
	switch runtime.GOARCH {
	case "arm", "mips", "mipsle":
		return 0
	case "arm64", "mips64", "mips64le":
		return 4 * 1024
	default:
		return 512 * 1024
	}
}

func TestBlock1PolicyDefaultsMatchGoXray(t *testing.T) {
	raw := ParsePolicyJSON(`null`, 0)
	var resp policyResponse
	if err := json.Unmarshal([]byte(raw), &resp); err != nil {
		t.Fatalf("unmarshal response: %v (raw=%s)", err, raw)
	}
	if !resp.OK {
		t.Fatalf("expected ok, got error: %s", resp.Error)
	}
	// Go Xray-core features/policy/policy.go SessionDefault():
	// Handshake=60s, ConnectionIdle=300s, UplinkOnly=1s, DownlinkOnly=1s
	if resp.Level.Handshake != 60 || resp.Level.ConnIdle != 300 || resp.Level.UplinkOnly != 1 || resp.Level.DownlinkOnly != 1 {
		t.Fatalf("unexpected default timeouts: %+v", resp.Level)
	}
	if resp.Level.BufferSize != expectedDefaultBufferSize() {
		t.Fatalf("expected default bufferSize=%d, got %d", expectedDefaultBufferSize(), resp.Level.BufferSize)
	}
	if resp.Level.StatsUserUplink || resp.Level.StatsUserDownlink || resp.Level.StatsUserOnline {
		t.Fatalf("expected default user stats false, got %+v", resp.Level)
	}
	if resp.System != (policySystemResult{}) {
		t.Fatalf("expected default system stats all false, got %+v", resp.System)
	}
}

func TestBlock1PolicyOverridesZeroAndBufferSize(t *testing.T) {
	cfg := `{
		"levels": {
			"0": {
				"handshake": 4,
				"connIdle": 120,
				"uplinkOnly": 0,
				"downlinkOnly": 0,
				"bufferSize": -1,
				"statsUserUplink": true,
				"statsUserDownlink": true,
				"statsUserOnline": true
			},
			"2": {
				"handshake": 10,
				"bufferSize": 16
			}
		},
		"system": {
			"statsInboundUplink": true,
			"statsInboundDownlink": false,
			"statsOutboundUplink": true,
			"statsOutboundDownlink": true
		}
	}`

	// Level 0: explicit zeros and bufferSize=-1 (unlimited)
	var r0 policyResponse
	if err := json.Unmarshal([]byte(ParsePolicyJSON(cfg, 0)), &r0); err != nil || !r0.OK {
		t.Fatalf("level 0 failed: err=%v resp=%+v", err, r0)
	}
	if r0.Level.Handshake != 4 || r0.Level.ConnIdle != 120 || r0.Level.UplinkOnly != 0 || r0.Level.DownlinkOnly != 0 {
		t.Fatalf("level 0 timeouts mismatch: %+v", r0.Level)
	}
	if r0.Level.BufferSize != -1 {
		t.Fatalf("expected bufferSize=-1, got %d", r0.Level.BufferSize)
	}
	if !r0.Level.StatsUserUplink || !r0.Level.StatsUserDownlink || !r0.Level.StatsUserOnline {
		t.Fatalf("level 0 stats mismatch: %+v", r0.Level)
	}
	if !r0.System.StatsInboundUplink || r0.System.StatsInboundDownlink || !r0.System.StatsOutboundUplink || !r0.System.StatsOutboundDownlink {
		t.Fatalf("system stats mismatch: %+v", r0.System)
	}

	// Level 2: bufferSize=16 -> 16*1024 = 16384, unspecified fields inherit SessionDefault
	var r2 policyResponse
	if err := json.Unmarshal([]byte(ParsePolicyJSON(cfg, 2)), &r2); err != nil || !r2.OK {
		t.Fatalf("level 2 failed: err=%v resp=%+v", err, r2)
	}
	if r2.Level.Handshake != 10 || r2.Level.ConnIdle != 300 || r2.Level.UplinkOnly != 1 || r2.Level.DownlinkOnly != 1 {
		t.Fatalf("level 2 timeouts mismatch: %+v", r2.Level)
	}
	if r2.Level.BufferSize != 16*1024 {
		t.Fatalf("expected bufferSize=16384, got %d", r2.Level.BufferSize)
	}

	// Unconfigured level 99: must return SessionDefault(), NOT level 0's overrides
	var r99 policyResponse
	if err := json.Unmarshal([]byte(ParsePolicyJSON(cfg, 99)), &r99); err != nil || !r99.OK {
		t.Fatalf("level 99 failed: err=%v resp=%+v", err, r99)
	}
	if r99.Level.Handshake != 60 || r99.Level.ConnIdle != 300 || r99.Level.UplinkOnly != 1 || r99.Level.DownlinkOnly != 1 {
		t.Fatalf("unconfigured level 99 must return SessionDefault, got %+v", r99.Level)
	}
	if r99.Level.BufferSize != expectedDefaultBufferSize() {
		t.Fatalf("unconfigured level 99 bufferSize mismatch: %d", r99.Level.BufferSize)
	}
}

func TestBlock1SockoptDomainStrategyAllVariants(t *testing.T) {
	cases := []struct {
		input    string
		expected string
	}{
		{"", "AsIs"},
		{"AsIs", "AsIs"},
		{"asis", "AsIs"},
		{"UseIP", "UseIP"},
		{"useip", "UseIP"},
		{"UseIPv4", "UseIPv4"},
		{"UseIPv6", "UseIPv6"},
		{"UseIPv4v6", "UseIPv4v6"},
		{"UseIPv6v4", "UseIPv6v4"},
		{"ForceIP", "ForceIP"},
		{"ForceIPv4", "ForceIPv4"},
		{"ForceIPv6", "ForceIPv6"},
		{"ForceIPv4v6", "ForceIPv4v6"},
		{"ForceIPv6v4", "ForceIPv6v4"},
	}
	for _, tc := range cases {
		raw := ParseSockoptJSON(`{"domainStrategy":"` + tc.input + `"}`)
		var resp sockoptResponse
		if err := json.Unmarshal([]byte(raw), &resp); err != nil {
			t.Fatalf("unmarshal(%q): %v", tc.input, err)
		}
		if !resp.OK {
			t.Fatalf("domainStrategy %q failed: %s", tc.input, resp.Error)
		}
		if resp.DomainStrategy != tc.expected {
			t.Fatalf("domainStrategy %q: got %q, want %q", tc.input, resp.DomainStrategy, tc.expected)
		}
	}

	// Unknown domainStrategy must fail
	var bad sockoptResponse
	_ = json.Unmarshal([]byte(ParseSockoptJSON(`{"domainStrategy":"BogusStrategy"}`)), &bad)
	if bad.OK {
		t.Fatalf("expected error for unknown domainStrategy")
	}
}

func TestBlock1SockoptFieldsTFOAndHappyEyeballs(t *testing.T) {
	// Defaults
	var def sockoptResponse
	if err := json.Unmarshal([]byte(ParseSockoptJSON(`{}`)), &def); err != nil || !def.OK {
		t.Fatalf("default sockopt failed: err=%v resp=%+v", err, def)
	}
	if def.TFO != 0 || def.TProxy != "off" || def.DomainStrategy != "AsIs" || def.AddressPortStrategy != "None" {
		t.Fatalf("unexpected sockopt defaults: %+v", def)
	}
	if def.HappyEyeballs != (happyEyeballsResult{PrioritizeIPv6: false, TryDelayMs: 0, Interleave: 1, MaxConcurrentTry: 4}) {
		t.Fatalf("unexpected happyEyeballs defaults: %+v", def.HappyEyeballs)
	}

	// TFO bool true -> 256, bool false -> -1, integer -> exact value
	for _, tc := range []struct {
		json string
		want int32
	}{
		{`{"tcpFastOpen": true}`, 256},
		{`{"tcpFastOpen": false}`, -1},
		{`{"tcpFastOpen": 128}`, 128},
		{`{"tcpFastOpen": 0}`, 0},
	} {
		var r sockoptResponse
		if err := json.Unmarshal([]byte(ParseSockoptJSON(tc.json)), &r); err != nil || !r.OK {
			t.Fatalf("tfo %s failed: %+v", tc.json, r)
		}
		if r.TFO != tc.want {
			t.Fatalf("tfo %s: got %d, want %d", tc.json, r.TFO, tc.want)
		}
	}

	// Full sockopt object
	full := `{
		"mark": 255,
		"tcpFastOpen": true,
		"tproxy": "tproxy",
		"domainStrategy": "ForceIPv4v6",
		"dialerProxy": "proxy-out",
		"tcpKeepAliveInterval": 15,
		"tcpKeepAliveIdle": 60,
		"tcpCongestion": "bbr",
		"tcpWindowClamp": 600,
		"tcpMaxSeg": 1440,
		"penetrate": true,
		"tcpUserTimeout": 10000,
		"v6only": true,
		"interface": "eth0",
		"tcpMptcp": true,
		"addressPortStrategy": "SrvPortAndAddress",
		"acceptProxyProtocol": true,
		"trustedXForwardedFor": ["127.0.0.1"],
		"happyEyeballs": {
			"prioritizeIPv6": true,
			"tryDelayMs": 250,
			"interleave": 2,
			"maxConcurrentTry": 8
		}
	}`
	var r sockoptResponse
	if err := json.Unmarshal([]byte(ParseSockoptJSON(full)), &r); err != nil || !r.OK {
		t.Fatalf("full sockopt failed: err=%v resp=%+v", err, r)
	}
	if r.Mark != 255 || r.TFO != 256 || r.TProxy != "tproxy" || r.DomainStrategy != "ForceIPv4v6" ||
		r.DialerProxy != "proxy-out" || r.TCPKeepAliveInterval != 15 || r.TCPKeepAliveIdle != 60 ||
		r.TCPCongestion != "bbr" || r.TCPWindowClamp != 600 || r.TCPMaxSeg != 1440 ||
		!r.Penetrate || r.TCPUserTimeout != 10000 || !r.V6Only || r.Interface != "eth0" ||
		!r.TCPMptcp || r.AddressPortStrategy != "SrvPortAndAddress" || !r.AcceptProxyProtocol {
		t.Fatalf("full sockopt mismatch: %+v", r)
	}
	if r.HappyEyeballs != (happyEyeballsResult{PrioritizeIPv6: true, TryDelayMs: 250, Interleave: 2, MaxConcurrentTry: 8}) {
		t.Fatalf("happyEyeballs mismatch: %+v", r.HappyEyeballs)
	}
}

func TestBlock1TLSConfigEnableSessionResumptionAndUseSystemCA(t *testing.T) {
	valid := `{
		"certificates": [{"certificateFile": "/tmp/a.crt", "keyFile": "/tmp/a.key"}],
		"enableSessionResumption": true,
		"useSystemCA": true,
		"rejectUnknownSni": true,
		"alpn": ["h2", "http/1.1"]
	}`
	var resp tlsValidateResponse
	if err := json.Unmarshal([]byte(ValidateConfigJSON(valid)), &resp); err != nil || !resp.OK {
		t.Fatalf("valid TLS config failed: err=%v resp=%+v", err, resp)
	}
	if !resp.EnableSessionResumption || !resp.UseSystemCA || !resp.RejectUnknownSni {
		t.Fatalf("TLS fields mismatch: %+v", resp)
	}

	// allowInsecure: true must be rejected just like Go Xray-core
	insecure := `{
		"certificates": [{"certificateFile": "/tmp/a.crt", "keyFile": "/tmp/a.key"}],
		"allowInsecure": true
	}`
	var bad tlsValidateResponse
	_ = json.Unmarshal([]byte(ValidateConfigJSON(insecure)), &bad)
	if bad.OK {
		t.Fatalf("expected allowInsecure=true to be rejected")
	}
}
