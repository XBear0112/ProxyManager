//go:build windows

package probe

import (
	"strings"

	"golang.org/x/sys/windows/registry"
)

const internetSettingsKey = `Software\Microsoft\Windows\CurrentVersion\Internet Settings`

// ReadSystemProxy reads HKCU Internet Settings with QUERY_VALUE only. It never
// writes, so it needs no elevation and cannot disturb the user's system proxy.
// Any failure degrades to "disabled" instead of an error, because a probe must
// never fail just because the registry is unreadable.
func ReadSystemProxy() SystemProxyStatus {
	status := SystemProxyStatus{Endpoints: []Endpoint{}}

	key, err := registry.OpenKey(registry.CURRENT_USER, internetSettingsKey, registry.QUERY_VALUE)
	if err != nil {
		return status
	}
	defer key.Close()

	enable, _, err := key.GetIntegerValue("ProxyEnable")
	if err != nil {
		return status
	}
	server, _, err := key.GetStringValue("ProxyServer")
	if err != nil {
		server = ""
	}
	status.RawServer = server

	if enable == 0 || strings.TrimSpace(server) == "" {
		return status
	}
	endpoints := ParseSystemProxyServer(server)
	if len(endpoints) == 0 {
		return status
	}
	status.Enabled = true
	status.Endpoints = endpoints
	return status
}
