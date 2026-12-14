package abi_tests

// Differential configuration fixtures (prototype/compat/fixtures) checked
// against the pinned upstream Xray-core parser. The Rust side runs the same
// fixtures in `cargo test --lib` (src/compat_tests.rs); both must agree with
// the expectation written in the fixture, which describes upstream behaviour.
//
// Upstream is driven as Xray itself loads a profile: decode the JSON, Build the
// protobuf config and, for whole profiles, create the core instance (core.New),
// which is where some checks (versions, log masks, duplicate users) happen.
// Nothing is started: no listener is bound and no network is used.

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	stderrors "errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/dns/fakedns"
	xlog "github.com/xtls/xray-core/app/log"
	"github.com/xtls/xray-core/app/policy"
	clog "github.com/xtls/xray-core/common/log"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	featpolicy "github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/features/routing"
	routingsession "github.com/xtls/xray-core/features/routing/session"
	"github.com/xtls/xray-core/infra/conf"
	"github.com/xtls/xray-core/infra/conf/serial"
	_ "github.com/xtls/xray-core/main/distro/all"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/reality"
	"github.com/xtls/xray-core/transport/internet/splithttp"
)

const fixturesDir = "../compat/fixtures"

type fixtureFile struct {
	Area  string        `json:"area"`
	Cases []fixtureCase `json:"cases"`
}

type routeRequest struct {
	Domain     string `json:"domain"`
	IP         string `json:"ip"`
	Port       uint16 `json:"port"`
	Network    string `json:"network"`
	InboundTag string `json:"inboundTag"`
	Protocol   string `json:"protocol"`
	Outbound   string `json:"outbound"`
}

type fixtureCase struct {
	ID         string          `json:"id"`
	Kind       string          `json:"kind"`
	Input      json.RawMessage `json:"input"`
	Level      uint32          `json:"level"`
	Expect     string          `json:"expect"`
	Category   string          `json:"category"`
	Effective  map[string]any  `json:"effective"`
	Requests   []routeRequest  `json:"requests"`
	Divergence string          `json:"divergence"`
	Rust       json.RawMessage `json:"rust"` // xrust's own outcome where it diverges; read by the Rust side
	Note       string          `json:"note"`
}

type outcome struct {
	err       error
	effective map[string]any
	routes    []string
}

func loadFixtures(t *testing.T) map[string]fixtureFile {
	t.Helper()
	paths, err := filepath.Glob(filepath.Join(fixturesDir, "*.json"))
	if err != nil || len(paths) == 0 {
		t.Fatalf("no fixtures in %s: %v", fixturesDir, err)
	}
	sort.Strings(paths)
	files := make(map[string]fixtureFile, len(paths))
	for _, path := range paths {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var file fixtureFile
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&file); err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		files[filepath.Base(path)] = file
	}
	return files
}

// decodeError marks a failure of the JSON decoding phase.
type decodeError struct{ err error }

func (e decodeError) Error() string { return e.err.Error() }
func (e decodeError) Unwrap() error { return e.err }

func decoded(err error) error {
	if err == nil {
		return nil
	}
	return decodeError{err}
}

// errorCategory sorts a failure the way the fixtures do: "type" when the JSON
// does not have the shape the decoder wants (syntax, wrong JSON type, integer
// out of range, a custom decoder refusing the shape), "value" for everything a
// decoder accepted but the config builder refused. Upstream decodes some nested
// blocks (inbound settings) inside Build, so JSON type errors found there count
// as "type" too.
func errorCategory(err error) string {
	var dec decodeError
	var syntax *json.SyntaxError
	var typ *json.UnmarshalTypeError
	if stderrors.As(err, &dec) || stderrors.As(err, &syntax) || stderrors.As(err, &typ) {
		return "type"
	}
	return "value"
}

func TestCompatFixturesAgainstUpstream(t *testing.T) {
	ids := map[string]bool{}
	total := 0
	for name, file := range loadFixtures(t) {
		for _, c := range file.Cases {
			c := c
			if ids[c.ID] {
				t.Fatalf("duplicate fixture id %q", c.ID)
			}
			ids[c.ID] = true
			total++
			t.Run(c.ID, func(t *testing.T) {
				checkCase(t, name, c)
			})
		}
	}
	if total < 30 {
		t.Fatalf("expected at least 30 fixture cases, got %d", total)
	}
}

func checkCase(t *testing.T, file string, c fixtureCase) {
	var out outcome
	switch c.Kind {
	case "policy":
		out = upstreamPolicy(c)
	case "sockopt":
		out = upstreamSockopt(c)
	case "reality":
		out = upstreamReality(c)
	case "xhttp":
		out = upstreamXhttp(c)
	case "log":
		out = upstreamLog(c)
	case "routing":
		out = upstreamRouting(c)
	case "fakedns":
		out = upstreamFakeDNS(c)
	case "profile":
		out = upstreamProfile(c.Input)
	default:
		t.Fatalf("%s: unknown kind %q", file, c.Kind)
	}
	switch c.Expect {
	case "reject":
		if out.err == nil {
			t.Fatalf("upstream accepted, fixture expects reject (%s)", c.Category)
		}
		if got := errorCategory(out.err); got != c.Category {
			t.Fatalf("upstream rejected with category %q, fixture says %q: %v", got, c.Category, out.err)
		}
	case "accept":
		if out.err != nil {
			t.Fatalf("upstream rejected, fixture expects accept: %v", out.err)
		}
		compareEffective(t, c.Effective, out.effective)
		if len(c.Requests) != len(out.routes) {
			t.Fatalf("routed %d of %d requests", len(out.routes), len(c.Requests))
		}
		for i, req := range c.Requests {
			if out.routes[i] != req.Outbound {
				t.Errorf("request %d %+v: upstream picked %q, fixture says %q", i, req, out.routes[i], req.Outbound)
			}
		}
	default:
		t.Fatalf("bad expect %q", c.Expect)
	}
}

// compareEffective compares the keys the fixture names, after a JSON round trip
// so numbers and nested values compare the same on both sides.
func compareEffective(t *testing.T, want, got map[string]any) {
	t.Helper()
	norm := func(v any) string {
		b, _ := json.Marshal(v)
		var x any
		_ = json.Unmarshal(b, &x)
		b, _ = json.Marshal(x)
		return string(b)
	}
	for key, value := range want {
		g, ok := got[key]
		if !ok {
			t.Errorf("effective %q: upstream harness does not report it", key)
			continue
		}
		if norm(g) != norm(value) {
			t.Errorf("effective %q: upstream %s, fixture %s", key, norm(g), norm(value))
		}
	}
}

func seconds(d time.Duration) uint64 { return uint64(d / time.Second) }

func upstreamPolicy(c fixtureCase) outcome {
	var cfg *conf.PolicyConfig
	if err := json.Unmarshal(c.Input, &cfg); err != nil {
		return outcome{err: decoded(err)}
	}
	var session featpolicy.Session
	var system featpolicy.System
	if cfg == nil {
		// No "policy" section: Xray registers features/policy.DefaultManager.
		session = featpolicy.SessionDefault()
	} else {
		built, err := cfg.Build()
		if err != nil {
			return outcome{err: err}
		}
		manager, err := policy.New(context.Background(), built)
		if err != nil {
			return outcome{err: err}
		}
		session = manager.ForLevel(c.Level)
		system = manager.ForSystem()
	}
	return outcome{effective: map[string]any{
		"handshake":             seconds(session.Timeouts.Handshake),
		"connIdle":              seconds(session.Timeouts.ConnectionIdle),
		"uplinkOnly":            seconds(session.Timeouts.UplinkOnly),
		"downlinkOnly":          seconds(session.Timeouts.DownlinkOnly),
		"bufferSize":            session.Buffer.PerConnection,
		"statsUserUplink":       session.Stats.UserUplink,
		"statsUserDownlink":     session.Stats.UserDownlink,
		"statsUserOnline":       session.Stats.UserOnline,
		"statsInboundUplink":    system.Stats.InboundUplink,
		"statsInboundDownlink":  system.Stats.InboundDownlink,
		"statsOutboundUplink":   system.Stats.OutboundUplink,
		"statsOutboundDownlink": system.Stats.OutboundDownlink,
	}}
}

// The names the Rust side prints (SockoptDomainStrategy::as_str).
var domainStrategyNames = map[internet.DomainStrategy]string{
	internet.DomainStrategy_AS_IS:      "AsIs",
	internet.DomainStrategy_USE_IP:     "UseIP",
	internet.DomainStrategy_USE_IP4:    "UseIPv4",
	internet.DomainStrategy_USE_IP6:    "UseIPv6",
	internet.DomainStrategy_USE_IP46:   "UseIPv4v6",
	internet.DomainStrategy_USE_IP64:   "UseIPv6v4",
	internet.DomainStrategy_FORCE_IP:   "ForceIP",
	internet.DomainStrategy_FORCE_IP4:  "ForceIPv4",
	internet.DomainStrategy_FORCE_IP6:  "ForceIPv6",
	internet.DomainStrategy_FORCE_IP46: "ForceIPv4v6",
	internet.DomainStrategy_FORCE_IP64: "ForceIPv6v4",
}

func upstreamSockopt(c fixtureCase) outcome {
	var cfg conf.SocketConfig
	if err := json.Unmarshal(c.Input, &cfg); err != nil {
		return outcome{err: decoded(err)}
	}
	s, err := cfg.Build()
	if err != nil {
		return outcome{err: err}
	}
	he := s.HappyEyeballs
	return outcome{effective: map[string]any{
		"mark":                 s.Mark,
		"tcpFastOpen":          s.Tfo,
		"tproxy":               strings.ToLower(s.Tproxy.String()),
		"domainStrategy":       domainStrategyNames[s.DomainStrategy],
		"addressPortStrategy":  s.AddressPortStrategy.String(),
		"tcpCongestion":        s.TcpCongestion,
		"tcpKeepAliveIdle":     s.TcpKeepAliveIdle,
		"tcpKeepAliveInterval": s.TcpKeepAliveInterval,
		"acceptProxyProtocol":  s.AcceptProxyProtocol,
		"happyEyeballs": map[string]any{
			"prioritizeIPv6":   he.PrioritizeIpv6,
			"tryDelayMs":       he.TryDelayMs,
			"interleave":       he.Interleave,
			"maxConcurrentTry": he.MaxConcurrentTry,
		},
	}}
}

func version3(v []byte, absent byte) []byte {
	if len(v) == 0 {
		return []byte{absent, absent, absent}
	}
	return v
}

func upstreamReality(c fixtureCase) outcome {
	var cfg conf.REALITYConfig
	if err := json.Unmarshal(c.Input, &cfg); err != nil {
		return outcome{err: decoded(err)}
	}
	msg, err := cfg.Build()
	if err != nil {
		return outcome{err: err}
	}
	r := msg.(*reality.Config)
	ids := make([]string, len(r.ShortIds))
	for i, id := range r.ShortIds {
		ids[i] = hex.EncodeToString(id)
	}
	ints := func(b []byte) []int {
		out := make([]int, len(b))
		for i, x := range b {
			out[i] = int(x)
		}
		return out
	}
	return outcome{effective: map[string]any{
		"targetType":  r.Type,
		"xver":        r.Xver,
		"serverNames": r.ServerNames,
		"shortIds":    ids,
		"maxTimeDiff": r.MaxTimeDiff,
		// An absent bound is no bound: 0.0.0 and 255.255.255 on the Rust side.
		"minClientVer": ints(version3(r.MinClientVer, 0)),
		"maxClientVer": ints(version3(r.MaxClientVer, 255)),
	}}
}

func rangeOf(r *splithttp.RangeConfig) map[string]any {
	if r == nil {
		return map[string]any{"from": 0, "to": 0}
	}
	return map[string]any{"from": r.From, "to": r.To}
}

func upstreamXhttp(c fixtureCase) outcome {
	var cfg conf.SplitHTTPConfig
	if err := json.Unmarshal(c.Input, &cfg); err != nil {
		return outcome{err: decoded(err)}
	}
	msg, err := cfg.Build()
	if err != nil {
		return outcome{err: err}
	}
	x := msg.(*splithttp.Config)
	return outcome{effective: map[string]any{
		"mode":                 x.Mode,
		"host":                 x.Host,
		"path":                 x.GetNormalizedPath(),
		"query":                x.GetNormalizedQuery(),
		"xPaddingBytes":        rangeOf(x.GetNormalizedXPaddingBytes()),
		"xPaddingObfsMode":     x.XPaddingObfsMode,
		"xPaddingKey":          x.XPaddingKey,
		"xPaddingHeader":       x.XPaddingHeader,
		"xPaddingPlacement":    x.XPaddingPlacement,
		"xPaddingMethod":       x.XPaddingMethod,
		"uplinkHTTPMethod":     x.GetNormalizedUplinkHTTPMethod(),
		"sessionIDPlacement":   x.GetNormalizedSessionPlacement(),
		"sessionIDKey":         x.GetNormalizedSessionKey(),
		"seqPlacement":         x.GetNormalizedSeqPlacement(),
		"seqKey":               x.GetNormalizedSeqKey(),
		"uplinkDataPlacement":  x.UplinkDataPlacement,
		"uplinkDataKey":        x.UplinkDataKey,
		"noGRPCHeader":         x.NoGRPCHeader,
		"noSSEHeader":          x.NoSSEHeader,
		"scMaxEachPostBytes":   rangeOf(x.GetNormalizedScMaxEachPostBytes()),
		"scMinPostsIntervalMs": rangeOf(x.GetNormalizedScMinPostsIntervalMs()),
		"scMaxBufferedPosts":   x.GetNormalizedScMaxBufferedPosts(),
		"scStreamUpServerSecs": rangeOf(x.GetNormalizedScStreamUpServerSecs()),
		"serverMaxHeaderBytes": x.GetNormalizedServerMaxHeaderBytes(),
		"xmux": map[string]any{
			"maxConcurrency":   rangeOf(x.Xmux.MaxConcurrency),
			"maxConnections":   rangeOf(x.Xmux.MaxConnections),
			"cMaxReuseTimes":   rangeOf(x.Xmux.CMaxReuseTimes),
			"hMaxRequestTimes": rangeOf(x.Xmux.HMaxRequestTimes),
			"hMaxReusableSecs": rangeOf(x.Xmux.HMaxReusableSecs),
			"hKeepAlivePeriod": x.Xmux.HKeepAlivePeriod,
		},
	}}
}

func logSink(kind xlog.LogType) string {
	switch kind {
	case xlog.LogType_None:
		return "none"
	case xlog.LogType_File:
		return "file"
	default:
		return "console"
	}
}

func upstreamLog(c fixtureCase) outcome {
	var cfg *conf.LogConfig
	if err := json.Unmarshal(c.Input, &cfg); err != nil {
		return outcome{err: decoded(err)}
	}
	if cfg == nil {
		cfg = &conf.LogConfig{}
	}
	built := cfg.Build()
	// app/log.New parses the mask when the instance is created.
	if _, _, err := xlog.ParseMaskAddress(built.MaskAddress); err != nil {
		return outcome{err: err}
	}
	level := map[clog.Severity]string{
		clog.Severity_Debug:   "debug",
		clog.Severity_Info:    "info",
		clog.Severity_Warning: "warning",
		clog.Severity_Error:   "error",
		clog.Severity_Unknown: "unknown",
	}[built.ErrorLogLevel]
	return outcome{effective: map[string]any{
		"access": logSink(built.AccessLogType),
		"error":  logSink(built.ErrorLogType),
		"level":  level,
	}}
}

// newInstance loads a profile as `xray run` does and creates the core without
// starting it.
func newInstance(raw []byte) (*core.Instance, error) {
	profile, err := serial.DecodeJSONConfig(bytes.NewReader(raw))
	if err != nil {
		return nil, decoded(err)
	}
	built, err := profile.Build()
	if err != nil {
		return nil, err
	}
	return core.New(built)
}

func upstreamFakeDNS(c fixtureCase) outcome {
	var cfg conf.FakeDNSConfig
	if err := json.Unmarshal(c.Input, &cfg); err != nil {
		return outcome{err: decoded(err)}
	}
	built, err := cfg.Build()
	if err != nil {
		return outcome{err: err}
	}
	// The pools are checked when the feature starts (app/dns/fakedns); for
	// FakeDNS that only allocates the in-memory LRU.
	holder, err := fakedns.NewFakeDNSHolderMulti(built)
	if err == nil {
		err = holder.Start()
		_ = holder.Close()
	}
	if err != nil {
		return outcome{err: err}
	}
	return outcome{effective: map[string]any{"pools": len(built.Pools)}}
}

func upstreamProfile(raw json.RawMessage) outcome {
	inst, err := newInstance(raw)
	if err != nil {
		return outcome{err: err}
	}
	_ = inst.Close()
	return outcome{effective: map[string]any{}}
}

func upstreamRouting(c fixtureCase) outcome {
	inst, err := newInstance(c.Input)
	if err != nil {
		return outcome{err: err}
	}
	defer inst.Close()
	router := inst.GetFeature(routing.RouterType()).(routing.Router)
	var cfg struct {
		Outbounds []struct {
			Tag string `json:"tag"`
		} `json:"outbounds"`
	}
	if err := json.Unmarshal(c.Input, &cfg); err != nil {
		return outcome{err: decoded(err)}
	}
	def := ""
	if len(cfg.Outbounds) > 0 {
		def = cfg.Outbounds[0].Tag
	}
	out := outcome{effective: map[string]any{}}
	for _, req := range c.Requests {
		var addr xnet.Address
		switch {
		case req.Domain != "" && req.IP != "":
			return outcome{err: fmt.Errorf("fixture request names both domain and ip")}
		case req.Domain != "":
			addr = xnet.DomainAddress(req.Domain)
		default:
			addr = xnet.ParseAddress(req.IP)
		}
		network := xnet.Network_TCP
		if req.Network == "udp" {
			network = xnet.Network_UDP
		}
		ctx := &routingsession.Context{
			Inbound:  &session.Inbound{Tag: req.InboundTag},
			Outbound: &session.Outbound{Target: xnet.Destination{Network: network, Address: addr, Port: xnet.Port(req.Port)}},
			Content:  &session.Content{Protocol: req.Protocol},
		}
		route, err := router.PickRoute(ctx)
		tag := def // no rule matched: the dispatcher uses the default handler
		if err == nil {
			tag = route.GetOutboundTag()
		}
		out.routes = append(out.routes, tag)
	}
	return out
}
