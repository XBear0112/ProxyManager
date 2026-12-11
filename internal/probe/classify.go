package probe

import (
	"net/netip"
	"sort"
	"strings"

	"proxymanager/internal/nettable"
)

// Verdicts produced by Classify.
const (
	VerdictNoNetwork       = "NO_NETWORK"
	VerdictProxiedOnly     = "PROXIED_ONLY"
	VerdictSystemProxyOnly = "SYSTEM_PROXY_ONLY"
	VerdictDirectBypass    = "DIRECT_BYPASS"
	VerdictMixedBypass     = "MIXED_BYPASS"
)

// Recommended escalation levels.
const (
	LevelL1          = "L1"
	LevelL3          = "L3"
	LevelSystemProxy = "SYSTEM_PROXY"
	LevelUnknown     = "UNKNOWN"
)

// Injection modes: how the probe offers its local proxy to the target.
const (
	InjectEnvOnly   = "env_only"
	InjectArgOnly   = "arg_only"
	InjectEnvAndArg = "env_and_arg"
	// InjectAuto 是智慧逐級探測：先測環境變數／系統代理，
	// 必要時自動遞增測試啟動參數（最多 2 輪）。
	InjectAuto = "auto"
)

// DefaultArgProxyFlag 是自動遞增第 2 輪時附加的啟動參數（單一事實來源）。
const DefaultArgProxyFlag = "--proxy-server=" + ProxyURLPlaceholder

// Proxy mechanisms reported alongside the verdict.
const (
	MechanismEnv         = "env"
	MechanismArg         = "arg"
	MechanismEnvOrArg    = "env_or_arg"
	MechanismSystemProxy = "system_proxy"
	MechanismBypass      = "bypass"
	MechanismNone        = "none"
)

// ClassifyOptions tunes loopback and system-proxy handling.
type ClassifyOptions struct {
	// TreatLoopbackNonProbeAsBypass counts loopback TCP connections that do
	// not target the probe port as bypass evidence.
	TreatLoopbackNonProbeAsBypass bool
	// SystemProxyEndpoints are the endpoints of the currently enabled Windows
	// system proxy; TCP to them is neither probe traffic nor bypass.
	SystemProxyEndpoints []Endpoint
	// InjectionMode decides which mechanism a PROXIED_ONLY verdict reports.
	InjectionMode string
}

// Classification is the pure verdict derived from probe hits plus observed
// connection events.
type Classification struct {
	Verdict          string              `json:"verdict"`
	RecommendedLevel string              `json:"recommended_level"`
	ProxyMechanism   string              `json:"proxy_mechanism"`
	ProbeHits        int                 `json:"probe_hits"`
	ProbeHitDetails  []Hit               `json:"probe_hit_details"`
	ProxiedTCP       []nettable.TCPEntry `json:"proxied_tcp"`
	SystemProxyTCP   []nettable.TCPEntry `json:"system_proxy_tcp"`
	BypassTCP        []nettable.TCPEntry `json:"bypass_tcp"`
	UDPSockets       []nettable.UDPEntry `json:"udp_sockets"`
	HasUDPActivity   bool                `json:"has_udp_activity"`
	BypassPIDs       []uint32            `json:"bypass_pids"`
}

func isLoopback(addr string) bool {
	a, err := netip.ParseAddr(addr)
	if err != nil {
		return false
	}
	return a.IsLoopback()
}

// parseIP normalises a textual address (optionally bracketed, as IPv6
// endpoints appear in the registry) into a comparable netip.Addr.
func parseIP(s string) (netip.Addr, bool) {
	t := strings.TrimSpace(s)
	t = strings.TrimPrefix(strings.TrimSuffix(t, "]"), "[")
	a, err := netip.ParseAddr(t)
	if err != nil {
		return netip.Addr{}, false
	}
	return a.Unmap(), true
}

// matchesSystemProxy reports whether a remote endpoint belongs to the enabled
// Windows system proxy. Addresses are compared after netip normalisation, so
// 0:0:0:0:0:0:0:1 and ::1 (or any other compressed/expanded IPv6 form) match.
func matchesSystemProxy(addr string, port uint16, endpoints []Endpoint) bool {
	addrIP, addrOK := parseIP(addr)
	for _, ep := range endpoints {
		if int(ep.Port) != int(port) {
			continue
		}
		if strings.EqualFold(ep.Host, "localhost") && isLoopback(addr) {
			return true
		}
		if epIP, ok := parseIP(ep.Host); ok {
			if addrOK && epIP == addrIP {
				return true
			}
			continue
		}
		if strings.EqualFold(ep.Host, addr) {
			return true
		}
	}
	return false
}

func mechanismForInjection(mode string) string {
	switch mode {
	case InjectArgOnly:
		return MechanismArg
	case InjectEnvAndArg:
		return MechanismEnvOrArg
	default:
		return MechanismEnv
	}
}

// Classify is a pure function: no I/O, no clocks, no globals.
func Classify(hits []Hit, tcp []nettable.TCPEntry, udp []nettable.UDPEntry, probePort uint16, opts ClassifyOptions) Classification {
	proxied := make([]nettable.TCPEntry, 0, len(tcp))
	sysProxy := make([]nettable.TCPEntry, 0, len(tcp))
	bypass := make([]nettable.TCPEntry, 0, len(tcp))

	for _, ev := range tcp {
		if ev.RemoteAddr == "127.0.0.1" && int(ev.RemotePort) == int(probePort) {
			proxied = append(proxied, ev)
			continue
		}
		// Must run before the loopback rule, otherwise a system proxy on
		// 127.0.0.1 would silently disappear from the report.
		if matchesSystemProxy(ev.RemoteAddr, ev.RemotePort, opts.SystemProxyEndpoints) {
			sysProxy = append(sysProxy, ev)
			continue
		}
		if isLoopback(ev.RemoteAddr) {
			if opts.TreatLoopbackNonProbeAsBypass {
				bypass = append(bypass, ev)
			}
			continue
		}
		bypass = append(bypass, ev)
	}

	udpSockets := make([]nettable.UDPEntry, 0, len(udp))
	udpSockets = append(udpSockets, udp...)

	hitDetails := make([]Hit, 0, len(hits))
	hitDetails = append(hitDetails, hits...)

	hasUDP := len(udpSockets) > 0
	hasBypass := len(bypass) > 0
	hasSysProxy := len(sysProxy) > 0
	nHits := len(hitDetails)

	var verdict, mechanism string
	switch {
	case nHits == 0 && !hasSysProxy && !hasBypass && !hasUDP:
		verdict, mechanism = VerdictNoNetwork, MechanismNone
	case nHits >= 1 && !hasSysProxy && !hasBypass && !hasUDP:
		verdict, mechanism = VerdictProxiedOnly, mechanismForInjection(opts.InjectionMode)
	case nHits == 0 && hasSysProxy && !hasBypass && !hasUDP:
		verdict, mechanism = VerdictSystemProxyOnly, MechanismSystemProxy
	case nHits == 0 && !hasSysProxy && (hasBypass || hasUDP):
		verdict, mechanism = VerdictDirectBypass, MechanismBypass
	default:
		verdict, mechanism = VerdictMixedBypass, MechanismBypass
	}

	pidSet := make(map[uint32]struct{}, len(bypass)+len(udpSockets))
	for _, ev := range bypass {
		pidSet[ev.PID] = struct{}{}
	}
	for _, ev := range udpSockets {
		pidSet[ev.PID] = struct{}{}
	}
	bypassPIDs := make([]uint32, 0, len(pidSet))
	for p := range pidSet {
		bypassPIDs = append(bypassPIDs, p)
	}
	sort.Slice(bypassPIDs, func(i, j int) bool { return bypassPIDs[i] < bypassPIDs[j] })

	return Classification{
		Verdict:          verdict,
		RecommendedLevel: RecommendedLevel(verdict),
		ProxyMechanism:   mechanism,
		ProbeHits:        nHits,
		ProbeHitDetails:  hitDetails,
		ProxiedTCP:       proxied,
		SystemProxyTCP:   sysProxy,
		BypassTCP:        bypass,
		UDPSockets:       udpSockets,
		HasUDPActivity:   hasUDP,
		BypassPIDs:       bypassPIDs,
	}
}

// RecommendedLevel maps a verdict to the escalation level the GUI should
// suggest.
func RecommendedLevel(verdict string) string {
	switch verdict {
	case VerdictProxiedOnly:
		return LevelL1
	case VerdictSystemProxyOnly:
		return LevelSystemProxy
	case VerdictDirectBypass, VerdictMixedBypass:
		return LevelL3
	default:
		return LevelUnknown
	}
}
