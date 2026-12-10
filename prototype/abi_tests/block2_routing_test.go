package abi_tests

import (
	"encoding/json"
	"testing"
)

type trieResp struct {
	OK      bool   `json:"ok"`
	Error   string `json:"error"`
	Matched bool   `json:"matched"`
}

type routeResp struct {
	OK          bool   `json:"ok"`
	Error       string `json:"error"`
	OutboundTag string `json:"outboundTag"`
	Blackhole   bool   `json:"blackhole"`
}

func TestBlock2DomainTrieMatching(t *testing.T) {
	rules := `["full:api.example.com", "domain:google.com", "domain:co.uk"]`
	cases := []struct {
		query string
		want  bool
	}{
		{"api.example.com", true},
		{"API.Example.COM", true},
		{"api.example.com.", true},
		{"sub.api.example.com", false},
		{"example.com", false},
		{"google.com", true},
		{"www.google.com", true},
		{"WWW.GOOGLE.COM.", true},
		{"a.b.c.google.com", true},
		{"notgoogle.com", false},
		{"google.com.evil.org", false},
		{"bbc.co.uk", true},
		{"uk", false},
		{"", false},
	}

	for _, tc := range cases {
		raw := DomainTrieMatch(rules, tc.query)
		var resp trieResp
		if err := json.Unmarshal([]byte(raw), &resp); err != nil {
			t.Fatalf("unmarshal %q failed: %v (raw=%s)", tc.query, err, raw)
		}
		if !resp.OK {
			t.Fatalf("DomainTrieMatch(%q) returned error: %s", tc.query, resp.Error)
		}
		if resp.Matched != tc.want {
			t.Errorf("DomainTrieMatch(%q) = %v, want %v", tc.query, resp.Matched, tc.want)
		}
	}
}

func TestBlock2RoutingRules(t *testing.T) {
	cfg := `{
		"outbounds": [
			{"tag": "direct", "protocol": "freedom"},
			{"tag": "proxy", "protocol": "freedom"},
			{"tag": "block", "protocol": "blackhole"}
		],
		"routing": {
			"rules": [
				{"type": "field", "domain": ["domain:blocked.example"], "outboundTag": "block"},
				{"type": "field", "ip": ["10.0.0.0/8"], "outboundTag": "direct"},
				{"type": "field", "port": "80,443,8000-8080", "network": "tcp", "inboundTag": ["in-socks"], "protocol": ["tls"], "outboundTag": "proxy"}
			]
		}
	}`

	cases := []struct {
		name string
		req  string
		want string
	}{
		{
			name: "domain suffix with uppercase and trailing dot",
			req:  `{"domain": "SUB.Blocked.Example.", "port": 443, "network": "tcp"}`,
			want: "block",
		},
		{
			name: "ip cidr match",
			req:  `{"ip": "10.20.30.40", "port": 53, "network": "udp"}`,
			want: "direct",
		},
		{
			name: "combined port+network+inbound+protocol match",
			req:  `{"domain": "example.org", "port": 8042, "network": "tcp", "inboundTag": "in-socks", "protocol": "tls"}`,
			want: "proxy",
		},
		{
			name: "default fallback to first outbound",
			req:  `{"domain": "unmatched.org", "port": 1234, "network": "udp"}`,
			want: "direct",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw := RouteEvalJSON(cfg, tc.req)
			var resp routeResp
			if err := json.Unmarshal([]byte(raw), &resp); err != nil {
				t.Fatalf("unmarshal failed: %v (raw=%s)", err, raw)
			}
			if !resp.OK {
				t.Fatalf("RouteEvalJSON returned error: %s", resp.Error)
			}
			if resp.OutboundTag != tc.want {
				t.Errorf("got outboundTag=%q, want %q", resp.OutboundTag, tc.want)
			}
		})
	}
}

func TestBlock2MissingBalancerTagRoutesToBlackhole(t *testing.T) {
	// CRITICAL: a rule referencing a non-existent balancerTag MUST NOT fail router
	// construction or crash, and MUST route matching traffic to blackhole.
	cfg := `{
		"outbounds": [
			{"tag": "direct", "protocol": "freedom"}
		],
		"routing": {
			"balancers": [],
			"rules": [
				{"type": "field", "domain": ["domain:missing-bal.test"], "balancerTag": "nonexistent-balancer"}
			]
		}
	}`

	raw := RouteEvalJSON(cfg, `{"domain": "app.missing-bal.test", "port": 443, "network": "tcp"}`)
	var resp routeResp
	if err := json.Unmarshal([]byte(raw), &resp); err != nil {
		t.Fatalf("unmarshal failed: %v (raw=%s)", err, raw)
	}
	if !resp.OK {
		t.Fatalf("expected missing balancerTag to succeed without crashing/failing, got error: %s", resp.Error)
	}
	if !resp.Blackhole {
		t.Errorf("expected blackhole=true for missing balancerTag, got blackhole=false (outboundTag=%q)", resp.OutboundTag)
	}
	if resp.OutboundTag != "block" {
		t.Errorf("expected outboundTag=\"block\" for missing balancerTag, got %q", resp.OutboundTag)
	}

	// Non-matching traffic still routes normally to default outbound.
	raw2 := RouteEvalJSON(cfg, `{"domain": "normal.example", "port": 443, "network": "tcp"}`)
	var resp2 routeResp
	if err := json.Unmarshal([]byte(raw2), &resp2); err != nil {
		t.Fatalf("unmarshal failed: %v (raw=%s)", err, raw2)
	}
	if !resp2.OK || resp2.OutboundTag != "direct" || resp2.Blackhole {
		t.Errorf("expected normal traffic -> direct (blackhole=false), got %+v", resp2)
	}
}
