// Package l3 提供 L3（驅動級）代理後端的統一接縫，以及以隔離子進程方式
// 啟動 ProxiFyre 的適配器。ProxiFyre 為 AGPL-3.0 元件，絕不同進程連結，
// 僅透過 jobrunner 啟動的獨立子進程與其互動。
package l3

import (
	"context"
	"errors"
	"time"
)

// 哨兵錯誤。
var (
	ErrNotElevated     = errors.New("l3: administrator privileges required")
	ErrExeNotFound     = errors.New("l3: proxifyre executable not found")
	ErrDriverMissing   = errors.New("l3: NDISAPI (ndisrd) driver not installed")
	ErrServiceConflict = errors.New("l3: ProxiFyreService is currently running")
	ErrOrphanBackup    = errors.New("l3: unrecovered config backup found; recover before starting")
	ErrInvalidSpec     = errors.New("l3: invalid session specification")
	ErrBackupInUse     = errors.New("l3: cannot recover backup while L3 is running")
)

// Backend 是 L3 後端的統一接縫（即計劃中的 L3Backend）。
type Backend interface {
	Name() string
	Preflight(ctx context.Context) PreflightReport
	Apply(ctx context.Context, spec SessionSpec) (Status, error)
	Stop(ctx context.Context) error
	Status() Status
	RecoverBackup() error
}

// Rule 描述一條應用層代理規則。
type Rule struct {
	AppID         string   `json:"app_id"`
	AppName       string   `json:"app_name"`
	ExePath       string   `json:"exe_path"`
	DirWhitelist  []string `json:"dir_whitelist,omitempty"`
	ProxyHost     string   `json:"proxy_host"`
	ProxyPort     int      `json:"proxy_port"`
	ProxyUsername string   `json:"proxy_username,omitempty"`
	// ProxyPassword 絕不序列化，避免在任何對外 DTO / 日誌中洩漏。
	ProxyPassword string `json:"-"`
}

// SessionSpec 是一次 L3 會話的完整規格。
type SessionSpec struct {
	Rules     []Rule `json:"rules"`
	BypassLAN bool   `json:"bypass_lan"`
	LogLevel  string `json:"log_level,omitempty"`
}

// ActiveRuleSummary 是不含任何憑證的規則摘要。
type ActiveRuleSummary struct {
	AppID        string   `json:"app_id"`
	AppName      string   `json:"app_name"`
	AppNames     []string `json:"app_names"`
	ProxyDisplay string   `json:"proxy_display"`
}

// DriverStatus 描述 NDISAPI 驅動狀態。
type DriverStatus struct {
	Installed bool   `json:"installed"`
	Running   bool   `json:"running"`
	Detail    string `json:"detail"`
}

// PreflightReport 是唯讀前置檢查結果。
type PreflightReport struct {
	Backend         string   `json:"backend"`
	IsAdmin         bool     `json:"is_admin"`
	ExePath         string   `json:"exe_path"`
	ExeFound        bool     `json:"exe_found"`
	DriverInstalled bool     `json:"driver_installed"`
	DriverRunning   bool     `json:"driver_running"`
	DriverDetail    string   `json:"driver_detail"`
	ServiceConflict bool     `json:"service_conflict"`
	ConfigPath      string   `json:"config_path"`
	HasOrphanBackup bool     `json:"has_orphan_backup"`
	Ready           bool     `json:"ready"`
	Issues          []string `json:"issues"`
}

// Status 是後端目前狀態快照。
type Status struct {
	Backend      string              `json:"backend"`
	Running      bool                `json:"running"`
	PID          uint32              `json:"pid"`
	ExePath      string              `json:"exe_path"`
	ConfigPath   string              `json:"config_path"`
	BackupActive bool                `json:"backup_active"`
	ActiveRules  []ActiveRuleSummary `json:"active_rules"`
	StartedAt    *time.Time          `json:"started_at,omitempty"`
	LastError    string              `json:"last_error,omitempty"`
}
