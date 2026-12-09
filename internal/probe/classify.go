package probe

import (
	"net/netip"
	"sort"

	"proxymanager/internal/nettable"
)

// Verdicts produced by Classify.
const (
	VerdictNoNetwork    = "NO_NETWORK"
	VerdictProxiedOnly  = "PROXIED_ONLY"
	VerdictDirectBypass = "DIRECT_BYPASS"
	VerdictMixedBypass  = "MIXED_BYPASS"
)

// Recommended escalation levels.
const (
	LevelL1      = "L1"
	LevelL3      = "L3"
	LevelUnknown = "UNKNOWN"
)

// ClassifyOptions tunes loopback handling.
type ClassifyOptions struct {
	// TreatLoopbackNonProbeAsBypass counts loopback TCP connections that do
	// not target the probe port as bypass evidence.
	TreatLoopbackNonProbeAsBypass bool
}

// Classification is the pure verdict derived from probe hits plus observed
// connection events.
type Classification struct {
	Verdict          string              `json:"verdict"`
	RecommendedLevel string              `json:"recommended_level"`
	ProbeHits        int                 `json:"probe_hits"`
	ProbeHitDetails  []Hit               `json:"probe_hit_details"`
	ProxiedTCP       []nettable.TCPEntry `json:"proxied_tcp"`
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

// Classify is a pure function: no I/O, no clocks, no globals.
func Classify(hits []Hit, tcp []nettable.TCPEntry, udp []nettable.UDPEntry, probePort uint16, opts ClassifyOptions) Classification {
	proxied := make([]nettable.TCPEntry, 0, len(tcp))
	bypass := make([]nettable.TCPEntry, 0, len(tcp))

	for _, ev := range tcp {
		if ev.RemoteAddr == "127.0.0.1" && int(ev.RemotePort) == int(probePort) {
			proxied = append(proxied, ev)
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
	nHits := len(hitDetails)

	var verdict string
	switch {
	case nHits == 0 && !hasBypass && !hasUDP:
		verdict = VerdictNoNetwork
	case nHits >= 1 && !hasBypass && !hasUDP:
		verdict = VerdictProxiedOnly
	case nHits == 0 && (hasBypass || hasUDP):
		verdict = VerdictDirectBypass
	default:
		verdict = VerdictMixedBypass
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
		ProbeHits:        nHits,
		ProbeHitDetails:  hitDetails,
		ProxiedTCP:       proxied,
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
	case VerdictDirectBypass, VerdictMixedBypass:
		return LevelL3
	default:
		return LevelUnknown
	}
}
