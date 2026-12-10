package abi_tests

import (
	"encoding/json"
	"testing"
)

type xhttpRangeResp struct {
	From uint32 `json:"from"`
	To   uint32 `json:"to"`
}

type xhttpXmuxResp struct {
	MaxConcurrency   xhttpRangeResp `json:"maxConcurrency"`
	MaxConnections   xhttpRangeResp `json:"maxConnections"`
	CMaxReuseTimes   xhttpRangeResp `json:"cMaxReuseTimes"`
	HMaxRequestTimes xhttpRangeResp `json:"hMaxRequestTimes"`
	HMaxReusableSecs xhttpRangeResp `json:"hMaxReusableSecs"`
	HKeepAlivePeriod int64          `json:"hKeepAlivePeriod"`
}

type xhttpConfigResp struct {
	OK                   bool              `json:"ok"`
	Error                string            `json:"error"`
	Host                 string            `json:"host"`
	Path                 string            `json:"path"`
	Query                string            `json:"query"`
	Mode                 string            `json:"mode"`
	Headers              map[string]string `json:"headers"`
	XPaddingBytes        xhttpRangeResp    `json:"xPaddingBytes"`
	XPaddingObfsMode     bool              `json:"xPaddingObfsMode"`
	XPaddingKey          string            `json:"xPaddingKey"`
	XPaddingHeader       string            `json:"xPaddingHeader"`
	XPaddingPlacement    string            `json:"xPaddingPlacement"`
	XPaddingMethod       string            `json:"xPaddingMethod"`
	UplinkHTTPMethod     string            `json:"uplinkHTTPMethod"`
	SessionIDPlacement   string            `json:"sessionIDPlacement"`
	SessionIDKey         string            `json:"sessionIDKey"`
	SeqPlacement         string            `json:"seqPlacement"`
	SeqKey               string            `json:"seqKey"`
	UplinkDataPlacement  string            `json:"uplinkDataPlacement"`
	UplinkDataKey        string            `json:"uplinkDataKey"`
	NoGRPCHeader         bool              `json:"noGRPCHeader"`
	NoSSEHeader          bool              `json:"noSSEHeader"`
	ScMaxEachPostBytes   xhttpRangeResp    `json:"scMaxEachPostBytes"`
	ScMinPostsIntervalMs xhttpRangeResp    `json:"scMinPostsIntervalMs"`
	ScMaxBufferedPosts   int               `json:"scMaxBufferedPosts"`
	ScStreamUpServerSecs xhttpRangeResp    `json:"scStreamUpServerSecs"`
	ServerMaxHeaderBytes int               `json:"serverMaxHeaderBytes"`
	HasDownloadSettings  bool              `json:"hasDownloadSettings"`
	Xmux                 xhttpXmuxResp     `json:"xmux"`
}

func parseXhttpConfig(t *testing.T, raw string) xhttpConfigResp {
	t.Helper()
	var resp xhttpConfigResp
	if err := json.Unmarshal([]byte(XhttpParseConfigJSON(raw)), &resp); err != nil {
		t.Fatalf("unmarshal xhttp response: %v", err)
	}
	return resp
}

func TestBlock5XhttpDefaults(t *testing.T) {
	resp := parseXhttpConfig(t, `{}`)
	if !resp.OK {
		t.Fatalf("expected ok, got error: %s", resp.Error)
	}
	if resp.Mode != "auto" {
		t.Fatalf("mode: got %q, want %q", resp.Mode, "auto")
	}
	if resp.Path != "/" {
		t.Fatalf("path: got %q, want %q", resp.Path, "/")
	}
	if resp.XPaddingBytes != (xhttpRangeResp{From: 100, To: 1000}) {
		t.Fatalf("xPaddingBytes: got %+v, want {100 1000}", resp.XPaddingBytes)
	}
	if resp.ScMaxEachPostBytes != (xhttpRangeResp{From: 1000000, To: 1000000}) {
		t.Fatalf("scMaxEachPostBytes: got %+v", resp.ScMaxEachPostBytes)
	}
	if resp.ScMinPostsIntervalMs != (xhttpRangeResp{From: 30, To: 30}) {
		t.Fatalf("scMinPostsIntervalMs: got %+v", resp.ScMinPostsIntervalMs)
	}
	if resp.ScMaxBufferedPosts != 30 {
		t.Fatalf("scMaxBufferedPosts: got %d, want 30", resp.ScMaxBufferedPosts)
	}
	if resp.ScStreamUpServerSecs != (xhttpRangeResp{From: 20, To: 80}) {
		t.Fatalf("scStreamUpServerSecs: got %+v, want {20 80}", resp.ScStreamUpServerSecs)
	}
	if resp.ServerMaxHeaderBytes != 8192 {
		t.Fatalf("serverMaxHeaderBytes: got %d, want 8192", resp.ServerMaxHeaderBytes)
	}
	if resp.UplinkHTTPMethod != "POST" {
		t.Fatalf("uplinkHTTPMethod: got %q, want POST", resp.UplinkHTTPMethod)
	}
	if resp.SessionIDPlacement != "path" || resp.SeqPlacement != "path" {
		t.Fatalf("placements: session=%q seq=%q", resp.SessionIDPlacement, resp.SeqPlacement)
	}
	// Default Xmux matches Go SplitHTTPConfig.Build()
	if resp.Xmux.MaxConnections != (xhttpRangeResp{From: 3, To: 3}) ||
		resp.Xmux.HMaxRequestTimes != (xhttpRangeResp{From: 600, To: 900}) ||
		resp.Xmux.HMaxReusableSecs != (xhttpRangeResp{From: 1800, To: 3000}) ||
		resp.Xmux.HKeepAlivePeriod != 0 {
		t.Fatalf("unexpected default xmux: %+v", resp.Xmux)
	}
}

func TestBlock5XhttpExtraOverrides(t *testing.T) {
	raw := `{
		"host": "cdn.example.com",
		"path": "api/v1?foo=bar",
		"mode": "stream-up",
		"scMaxBufferedPosts": 99,
		"extra": {
			"host": "ignored.example.com",
			"path": "/ignored",
			"mode": "packet-up",
			"noGRPCHeader": true,
			"noSSEHeader": true,
			"xPaddingBytes": "200-500",
			"headers": {"X-Custom": "1"},
			"xmux": {
				"maxConcurrency": "16-32",
				"cMaxReuseTimes": 0,
				"hKeepAlivePeriod": 60
			},
			"downloadSettings": {"address": "1.2.3.4"}
		}
	}`
	resp := parseXhttpConfig(t, raw)
	if !resp.OK {
		t.Fatalf("expected ok, got error: %s", resp.Error)
	}
	if resp.Host != "cdn.example.com" || resp.Path != "/api/v1/" || resp.Query != "foo=bar" || resp.Mode != "stream-up" {
		t.Fatalf("top-level fields not preserved: host=%q path=%q query=%q mode=%q", resp.Host, resp.Path, resp.Query, resp.Mode)
	}
	if !resp.NoGRPCHeader || !resp.NoSSEHeader {
		t.Fatalf("expected noGRPCHeader & noSSEHeader true")
	}
	if resp.ScMaxBufferedPosts != 30 {
		t.Fatalf("expected outer scMaxBufferedPosts replaced by extra default 30, got %d", resp.ScMaxBufferedPosts)
	}
	if resp.XPaddingBytes != (xhttpRangeResp{From: 200, To: 500}) {
		t.Fatalf("xPaddingBytes: got %+v", resp.XPaddingBytes)
	}
	if resp.Headers["X-Custom"] != "1" {
		t.Fatalf("headers: got %+v", resp.Headers)
	}
	if resp.Xmux.MaxConcurrency != (xhttpRangeResp{From: 16, To: 32}) ||
		resp.Xmux.MaxConnections != (xhttpRangeResp{From: 0, To: 0}) ||
		resp.Xmux.HKeepAlivePeriod != 60 {
		t.Fatalf("xmux: got %+v", resp.Xmux)
	}
	if !resp.HasDownloadSettings {
		t.Fatalf("expected hasDownloadSettings=true")
	}
}

func TestBlock5XhttpRangesModesAndValidation(t *testing.T) {
	// Reversed range "500-100" normalizes to {100, 500}; integer 250 -> {250, 250}
	resp := parseXhttpConfig(t, `{
		"mode": "packet-up",
		"path": "x",
		"sessionIDPlacement": "query",
		"seqPlacement": "header",
		"xPaddingBytes": "500-100",
		"scMaxEachPostBytes": 500000,
		"scMinPostsIntervalMs": "10",
		"scStreamUpServerSecs": "15-45"
	}`)
	if !resp.OK {
		t.Fatalf("expected ok, got error: %s", resp.Error)
	}
	// Neither session nor seq is in path -> no trailing slash added
	if resp.Path != "/x" {
		t.Fatalf("path without path-placement: got %q, want %q", resp.Path, "/x")
	}
	if resp.SessionIDKey != "x_session" || resp.SeqKey != "X-Seq" {
		t.Fatalf("default keys: session=%q seq=%q", resp.SessionIDKey, resp.SeqKey)
	}
	if resp.XPaddingBytes != (xhttpRangeResp{From: 100, To: 500}) {
		t.Fatalf("reversed range: got %+v", resp.XPaddingBytes)
	}
	if resp.ScMaxEachPostBytes != (xhttpRangeResp{From: 500000, To: 500000}) {
		t.Fatalf("int range: got %+v", resp.ScMaxEachPostBytes)
	}
	if resp.ScMinPostsIntervalMs != (xhttpRangeResp{From: 10, To: 10}) {
		t.Fatalf("string single range: got %+v", resp.ScMinPostsIntervalMs)
	}

	// Invalid cases matching Go SplitHTTPConfig.Build()
	invalidCases := []struct {
		name string
		raw  string
	}{
		{"bad_mode", `{"mode": "bogus"}`},
		{"download_in_stream_one", `{"mode": "stream-one", "downloadSettings": {}}`},
		{"host_in_headers", `{"headers": {"Host": "evil.com"}}`},
		{"zero_padding_from", `{"xPaddingBytes": "0-100"}`},
		{"zero_post_from", `{"scMaxEachPostBytes": "0-100"}`},
		{"xmux_both_conn_and_conc", `{"xmux": {"maxConnections": 2, "maxConcurrency": 4}}`},
		{"get_outside_packet_up", `{"mode": "stream-up", "uplinkHTTPMethod": "GET"}`},
		{"cookie_data_outside_packet_up", `{"mode": "stream-one", "uplinkDataPlacement": "cookie"}`},
	}
	for _, tc := range invalidCases {
		r := parseXhttpConfig(t, tc.raw)
		if r.OK {
			t.Fatalf("%s: expected error, got ok", tc.name)
		}
	}
}
