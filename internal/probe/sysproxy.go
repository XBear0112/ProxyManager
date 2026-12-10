package probe

import (
	"net"
	"sort"
	"strconv"
	"strings"
)

// Endpoint is one host:port pair parsed out of the Windows system proxy
// setting.
type Endpoint struct {
	Host string `json:"host"`
	Port uint16 `json:"port"`
}

// SystemProxyStatus is a read-only snapshot of the Windows system proxy.
type SystemProxyStatus struct {
	Enabled   bool       `json:"enabled"`
	RawServer string     `json:"raw_server"`
	Endpoints []Endpoint `json:"endpoints"`
}

// ParseSystemProxyServer parses the ProxyServer registry value. Supported
// forms: "127.0.0.1:7897", "http://127.0.0.1:7897", "[::1]:7897",
// "localhost:7897" and the per-protocol list
// "http=127.0.0.1:7897;https=127.0.0.1:7897;socks=127.0.0.1:7898".
//
// Invalid entries are skipped, the result is de-duplicated and sorted by
// (Host, Port) so callers always observe a deterministic order. The result is
// never nil.
func ParseSystemProxyServer(raw string) []Endpoint {
	out := make([]Endpoint, 0, 4)
	seen := make(map[Endpoint]struct{}, 4)

	for _, part := range strings.Split(raw, ";") {
		seg := strings.TrimSpace(part)
		if seg == "" {
			continue
		}
		// Per-protocol form "http=host:port" (a scheme never contains '=').
		if idx := strings.IndexByte(seg, '='); idx >= 0 {
			seg = strings.TrimSpace(seg[idx+1:])
		}
		if idx := strings.Index(seg, "://"); idx >= 0 {
			seg = seg[idx+3:]
		}
		seg = strings.TrimSpace(strings.TrimSuffix(seg, "/"))
		if seg == "" {
			continue
		}
		host, portStr, err := net.SplitHostPort(seg)
		if err != nil {
			continue
		}
		host = strings.TrimSpace(host)
		if host == "" {
			continue
		}
		port, err := strconv.Atoi(strings.TrimSpace(portStr))
		if err != nil || port < 1 || port > 65535 {
			continue
		}
		ep := Endpoint{Host: host, Port: uint16(port)}
		if _, dup := seen[ep]; dup {
			continue
		}
		seen[ep] = struct{}{}
		out = append(out, ep)
	}

	sort.Slice(out, func(i, j int) bool {
		if out[i].Host != out[j].Host {
			return out[i].Host < out[j].Host
		}
		return out[i].Port < out[j].Port
	})
	return out
}
