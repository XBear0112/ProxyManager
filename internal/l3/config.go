package l3

import (
	"encoding/json"
	"fmt"
	"net"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"proxymanager/internal/profile"
)

// ProxiFyreProxy 是 ProxiFyre v2.9.0 相容的單條 proxy 規則。
type ProxiFyreProxy struct {
	AppNames                 []string `json:"appNames"`
	Socks5ProxyEndpoint      string   `json:"socks5ProxyEndpoint"`
	Socks5Transport          string   `json:"socks5Transport"`
	Username                 string   `json:"username,omitempty"`
	Password                 string   `json:"password,omitempty"`
	SupportedProtocols       []string `json:"supportedProtocols"`
	SupportedAddressFamilies []string `json:"supportedAddressFamilies"`
}

// ProxiFyreConfig 是 ProxiFyre v2.9.0 相容的 app-config.json 結構。
type ProxiFyreConfig struct {
	LogLevel  string           `json:"logLevel"`
	BypassLan bool             `json:"bypassLan"`
	Proxies   []ProxiFyreProxy `json:"proxies"`
}

// normalizeLogLevel 以 profile 套件為唯一事實來源正規化並校驗日誌等級。
func normalizeLogLevel(in string) (string, error) {
	v := strings.TrimSpace(in)
	if v == "" {
		v = profile.DefaultL3LogLevel
	}
	if !profile.IsValidL3LogLevel(v) {
		return "", fmt.Errorf("%w: unsupported log level %q", ErrInvalidSpec, in)
	}
	return v, nil
}

// BuildAppNames 產出確定性順序的 appNames：exe basename 在最前，其餘依 dirWhitelist
// 輸入順序附加，並以大小寫不敏感方式去重。
func BuildAppNames(exePath string, dirWhitelist []string) ([]string, error) {
	trimmed := strings.TrimSpace(exePath)
	if trimmed == "" {
		return nil, fmt.Errorf("%w: exe path is required", ErrInvalidSpec)
	}
	base := filepath.Base(filepath.Clean(trimmed))
	switch base {
	case "", ".", "..", `\`, "/":
		return nil, fmt.Errorf("%w: invalid exe path %q", ErrInvalidSpec, exePath)
	}

	out := []string{base}
	seen := map[string]struct{}{strings.ToLower(base): {}}
	for _, dir := range dirWhitelist {
		v := strings.TrimSpace(dir)
		if v == "" {
			continue
		}
		v = filepath.Clean(v)
		if v == "" || v == "." {
			continue
		}
		key := strings.ToLower(v)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, v)
	}
	return out, nil
}

// BuildProxiFyreConfig 驗證規格並產出確定性的 ProxiFyre 設定與不含密碼的規則摘要。
func BuildProxiFyreConfig(spec SessionSpec) (ProxiFyreConfig, []ActiveRuleSummary, error) {
	if len(spec.Rules) == 0 {
		return ProxiFyreConfig{}, nil, fmt.Errorf("%w: at least one rule is required", ErrInvalidSpec)
	}
	level, err := normalizeLogLevel(spec.LogLevel)
	if err != nil {
		return ProxiFyreConfig{}, nil, err
	}

	rules := make([]Rule, len(spec.Rules))
	copy(rules, spec.Rules)
	seenIDs := make(map[string]struct{}, len(rules))
	for i := range rules {
		r := &rules[i]
		r.AppID = strings.TrimSpace(r.AppID)
		r.AppName = strings.TrimSpace(r.AppName)
		r.ProxyHost = strings.TrimSpace(r.ProxyHost)
		r.ProxyUsername = strings.TrimSpace(r.ProxyUsername)
		if r.AppID == "" {
			return ProxiFyreConfig{}, nil, fmt.Errorf("%w: rule[%d] app id is required", ErrInvalidSpec, i)
		}
		if _, dup := seenIDs[r.AppID]; dup {
			return ProxiFyreConfig{}, nil, fmt.Errorf("%w: duplicate app id %q", ErrInvalidSpec, r.AppID)
		}
		seenIDs[r.AppID] = struct{}{}
		if r.ProxyHost == "" {
			return ProxiFyreConfig{}, nil, fmt.Errorf("%w: rule %q proxy host is required", ErrInvalidSpec, r.AppID)
		}
		if r.ProxyPort < 1 || r.ProxyPort > 65535 {
			return ProxiFyreConfig{}, nil, fmt.Errorf("%w: rule %q proxy port %d out of range 1..65535", ErrInvalidSpec, r.AppID, r.ProxyPort)
		}
	}
	sort.SliceStable(rules, func(i, j int) bool { return rules[i].AppID < rules[j].AppID })

	cfg := ProxiFyreConfig{
		LogLevel:  level,
		BypassLan: spec.BypassLAN,
		Proxies:   make([]ProxiFyreProxy, 0, len(rules)),
	}
	summaries := make([]ActiveRuleSummary, 0, len(rules))

	for _, r := range rules {
		names, err := BuildAppNames(r.ExePath, r.DirWhitelist)
		if err != nil {
			return ProxiFyreConfig{}, nil, err
		}
		endpoint := net.JoinHostPort(r.ProxyHost, strconv.Itoa(r.ProxyPort))
		cfg.Proxies = append(cfg.Proxies, ProxiFyreProxy{
			AppNames:                 names,
			Socks5ProxyEndpoint:      endpoint,
			Socks5Transport:          "TCP",
			Username:                 r.ProxyUsername,
			Password:                 r.ProxyPassword,
			SupportedProtocols:       []string{"TCP", "UDP"},
			SupportedAddressFamilies: []string{"IPv4", "IPv6"},
		})
		summaries = append(summaries, ActiveRuleSummary{
			AppID:        r.AppID,
			AppName:      r.AppName,
			AppNames:     append([]string(nil), names...),
			ProxyDisplay: "socks5://" + endpoint,
		})
	}
	return cfg, summaries, nil
}

// MarshalProxiFyreConfig 產出縮排 JSON 並以換行結尾。
func MarshalProxiFyreConfig(cfg ProxiFyreConfig) ([]byte, error) {
	buf, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("l3: marshal proxifyre config: %w", err)
	}
	return append(buf, '\n'), nil
}
