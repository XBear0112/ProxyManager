// Package profile 提供 ProxyManager 的本機 JSON 持久化（代理節點、App 清單、探測歷史）。
package profile

import (
	"errors"
	"net"
	"net/url"
	"strconv"
	"time"
)

// SchemaVersion 是目前支援的資料檔結構版本。
const SchemaVersion = 1

// MaxHistoryEntries 是探測歷史保留的最大筆數。
const MaxHistoryEntries = 100

// L3 引擎設定常數。
const (
	// L3BackendProxiFyre 是目前唯一允許的 L3 後端識別碼。
	L3BackendProxiFyre = "proxifyre"
	// DefaultL3LogLevel 是 L3 後端預設日誌等級。
	DefaultL3LogLevel = "Error"
)

// IsValidL3LogLevel 回傳 level 是否為 L3 後端支援的日誌等級；
// 這是 L3 日誌等級的唯一事實來源（l3 套件與 store 皆引用此函式）。
func IsValidL3LogLevel(level string) bool {
	switch level {
	case "None", "Error", "Info", "Debug", "All":
		return true
	default:
		return false
	}
}

// L3Settings 描述 L3 引擎的持久化設定。
type L3Settings struct {
	Backend       string `json:"backend,omitempty"`
	ProxiFyrePath string `json:"proxifyre_path,omitempty"`
	BypassLAN     *bool  `json:"bypass_lan,omitempty"`
	LogLevel      string `json:"log_level,omitempty"`
}

// EffectiveBypassLAN 回傳實際生效的 LAN 繞過設定；未明確設定時預設為 true。
func (l L3Settings) EffectiveBypassLAN() bool {
	if l.BypassLAN == nil {
		return true
	}
	return *l.BypassLAN
}

// 支援的代理協定。
const (
	ProtocolHTTP   = "http"
	ProtocolSOCKS5 = "socks5"
)

// 支援的運行模式。
const (
	ModeL1 = "L1"
	ModeL3 = "L3"
	// ModeSystem 是「原生啟動・跟隨系統代理」模式：不綁定代理節點、
	// 不注入任何代理環境變數、不展開參數佔位符，但仍受 Job Object 進程樹管控。
	ModeSystem = "SYSTEM"
	ModeAuto   = "AUTO"
)

// 哨兵錯誤。
var (
	ErrNotFound          = errors.New("profile: not found")
	ErrProxyInUse        = errors.New("profile: proxy is referenced by one or more apps")
	ErrUnsupportedSchema = errors.New("profile: unsupported schema version")
)

// ProxyProfile 描述一個上游代理節點。
type ProxyProfile struct {
	ID           string    `json:"id"`
	Name         string    `json:"name"`
	Protocol     string    `json:"protocol"`
	Host         string    `json:"host"`
	Port         int       `json:"port"`
	Username     string    `json:"username,omitempty"`
	Password     string    `json:"password,omitempty"`
	UDPSupported *bool     `json:"udp_supported,omitempty"`
	UpdatedAt    time.Time `json:"updated_at"`
}

// URL 產出可直接使用的代理 URL，正確處理 IPv6 與選填帳密編碼。
func (p ProxyProfile) URL() string {
	u := url.URL{
		Scheme: p.Protocol,
		Host:   net.JoinHostPort(p.Host, strconv.Itoa(p.Port)),
	}
	switch {
	case p.Username != "" && p.Password != "":
		u.User = url.UserPassword(p.Username, p.Password)
	case p.Username != "":
		// 僅帳號時不得輸出多餘的 user:@。
		u.User = url.User(p.Username)
	case p.Password != "":
		u.User = url.UserPassword("", p.Password)
	}
	return u.String()
}

// AppProfile 描述一個被代理的軟體。
type AppProfile struct {
	ID             string            `json:"id"`
	Name           string            `json:"name"`
	ExePath        string            `json:"exe_path"`
	Args           []string          `json:"args,omitempty"`
	WorkDir        string            `json:"work_dir,omitempty"`
	ProxyID        string            `json:"proxy_id,omitempty"`
	Mode           string            `json:"mode"`
	NoProxy        string            `json:"no_proxy,omitempty"`
	ExtraEnv       map[string]string `json:"extra_env,omitempty"`
	L3DirWhitelist []string          `json:"l3_dir_whitelist,omitempty"`
	LastVerdict    string            `json:"last_verdict,omitempty"`
	LastMechanism  string            `json:"last_mechanism,omitempty"`
	UpdatedAt      time.Time         `json:"updated_at"`
}

// ProbeHistoryEntry 是一筆探測紀錄。
type ProbeHistoryEntry struct {
	ID               string    `json:"id"`
	AppID            string    `json:"app_id,omitempty"`
	Command          []string  `json:"command"`
	Verdict          string    `json:"verdict"`
	RecommendedLevel string    `json:"recommended_level"`
	ProbeHits        int       `json:"probe_hits"`
	BypassTCPCount   int       `json:"bypass_tcp_count"`
	UDPSocketCount   int       `json:"udp_socket_count"`
	BypassPIDs       []uint32  `json:"bypass_pids"`
	Timestamp        time.Time `json:"timestamp"`
}

// DataFile 是落盤的完整資料結構。
type DataFile struct {
	SchemaVersion int                 `json:"schema_version"`
	Proxies       []ProxyProfile      `json:"proxies"`
	Apps          []AppProfile        `json:"apps"`
	History       []ProbeHistoryEntry `json:"history"`
	L3            L3Settings          `json:"l3,omitempty"`
}

func cloneStrings(in []string) []string {
	if in == nil {
		return nil
	}
	out := make([]string, len(in))
	copy(out, in)
	return out
}

func cloneUint32(in []uint32) []uint32 {
	if in == nil {
		return nil
	}
	out := make([]uint32, len(in))
	copy(out, in)
	return out
}

func cloneStringMap(in map[string]string) map[string]string {
	if in == nil {
		return nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func cloneProxy(p ProxyProfile) ProxyProfile {
	if p.UDPSupported != nil {
		v := *p.UDPSupported
		p.UDPSupported = &v
	}
	return p
}

func cloneApp(a AppProfile) AppProfile {
	a.Args = cloneStrings(a.Args)
	a.L3DirWhitelist = cloneStrings(a.L3DirWhitelist)
	a.ExtraEnv = cloneStringMap(a.ExtraEnv)
	return a
}

func cloneHistory(h ProbeHistoryEntry) ProbeHistoryEntry {
	h.Command = cloneStrings(h.Command)
	h.BypassPIDs = cloneUint32(h.BypassPIDs)
	return h
}

// cloneL3Settings 深拷貝 L3 設定；BypassLAN 是指標，必須獨立複製。
func cloneL3Settings(in L3Settings) L3Settings {
	out := in
	if in.BypassLAN != nil {
		v := *in.BypassLAN
		out.BypassLAN = &v
	}
	return out
}

func cloneData(d DataFile) DataFile {
	out := DataFile{SchemaVersion: d.SchemaVersion, L3: cloneL3Settings(d.L3)}
	out.Proxies = make([]ProxyProfile, 0, len(d.Proxies))
	for _, p := range d.Proxies {
		out.Proxies = append(out.Proxies, cloneProxy(p))
	}
	out.Apps = make([]AppProfile, 0, len(d.Apps))
	for _, a := range d.Apps {
		out.Apps = append(out.Apps, cloneApp(a))
	}
	out.History = make([]ProbeHistoryEntry, 0, len(d.History))
	for _, h := range d.History {
		out.History = append(out.History, cloneHistory(h))
	}
	return out
}
