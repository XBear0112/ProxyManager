// Package app 提供 Wails 綁定服務層：代理節點與軟體清單 CRUD、SOCKS5 自檢、
// L1 一鍵啟動與運行中會話管理、一鍵繞過探測與歷史查詢。
//
// 所有外部相依（行程啟動、SOCKS5 自檢、繞過探測、選檔、時鐘）皆經由 Options
// 注入，因此整個服務層可在零外網、零真實使用者資料目錄的條件下離線接縫測試。
package app

import (
	"context"
	"time"

	"proxymanager/internal/jobrunner"
	"proxymanager/internal/l3"
	"proxymanager/internal/nettable"
	"proxymanager/internal/probe"
	"proxymanager/internal/socksprobe"
)

// Version 是本應用的版本字串。
const Version = "1.0.0"

// ProcessHandle 是服務層對「一個受 Job Object 管控的行程」的最小相依。
// *jobrunner.Runner 天然滿足此介面，無需修改 jobrunner。
type ProcessHandle interface {
	RootPID() uint32
	WaitExit(timeout time.Duration) (bool, error)
	Close() error
}

// Options 描述服務層可注入的接縫；零值欄位會在 NewService 中補上預設實作。
type Options struct {
	// SocksProber 預設為 socksprobe.Probe。
	SocksProber func(ctx context.Context, cfg socksprobe.Config) (*socksprobe.Result, error)
	// BypassProber 預設為 probe.Run。
	BypassProber func(ctx context.Context, cfg probe.RunConfig) (*probe.Report, error)
	// Starter 預設呼叫 jobrunner.Start。
	Starter func(cfg jobrunner.LaunchConfig) (ProcessHandle, error)
	// FilePicker 為選填；未注入時 PickExecutable 回傳錯誤。
	FilePicker func(ctx context.Context) (string, error)
	// Clock 預設為 time.Now。
	Clock func() time.Time
	// SystemProxyReader 預設為 probe.ReadSystemProxy（唯讀查詢註冊表）。
	SystemProxyReader func() probe.SystemProxyStatus
	// L3Backend 為選填；未注入時 NewService 會建立預設的 *l3.ProxiFyreAdapter。
	L3Backend l3.Backend
	// L3WatchdogStarter 為選填；僅在 L3Backend 未注入時傳遞給預設 ProxiFyreAdapter，
	// 用於啟動「主進程異常終止時自動還原設定」的崩潰清理看門狗。
	L3WatchdogStarter l3.WatchdogStarter
	// Quitter 為選填；供 RequestQuit 觸發真正的退出流程（關托盤、關視窗、終止會話）。
	Quitter func(ctx context.Context)
	// L3Installer 為選填；零值時建立預設的 *l3.ProxiFyreInstaller。
	L3Installer l3.Installer
	// InstallerPicker 為選填；供 PickInstallerFile 選取 .exe / .msi。
	InstallerPicker func(ctx context.Context) (string, error)
	// RelaunchElevated 為選填；零值時使用 os.Executable() + l3.LaunchElevatedNoWait。
	RelaunchElevated func(args []string) error
	// InitialView 由 main.go 傳入 --view 值（例如 "l3"）。
	InitialView string
}

// CrashRecoveryReport 是啟動時 L3 殘留備份的自動恢復結果。
type CrashRecoveryReport struct {
	Checked         bool       `json:"checked"`
	Detected        bool       `json:"detected"`
	AutoRecovered   bool       `json:"auto_recovered"`
	// Resolved 代表問題是否已解決；與 AutoRecovered 分開，
	// 讓前端能區分「啟動時自動還原」與「事後手動還原」。
	Resolved        bool       `json:"resolved"`
	NeedsAdmin      bool       `json:"needs_admin"`
	ServiceConflict bool       `json:"service_conflict"`
	ConfigPath      string     `json:"config_path,omitempty"`
	Detail          string     `json:"detail,omitempty"`
	Error           string     `json:"error,omitempty"`
	CheckedAt       *time.Time `json:"checked_at,omitempty"`
}

// AppInfo 是應用資訊 DTO。
type AppInfo struct {
	Version     string `json:"version"`
	DataPath    string `json:"data_path"`
	Platform    string `json:"platform"`
	InitialView string `json:"initial_view,omitempty"`
}

// L3InstallRequest 是一次 L3 一鍵安裝請求。
type L3InstallRequest struct {
	Source      string `json:"source"`       // "github" | "local"
	LocalPath   string `json:"local_path"`
	ProxyID     string `json:"proxy_id"`     // 選填：下載 GitHub Release 時使用的已儲存代理節點 ID
	AutoElevate bool   `json:"auto_elevate"` // 安裝完成且目前非管理員時是否主動提權重啟
}

// L3InstallResponse 是安裝結果；安裝成功但提權失敗時 ElevateError 非空。
type L3InstallResponse struct {
	Result            *l3.InstallResult `json:"result"`
	AutoDetectedPath  string            `json:"auto_detected_path,omitempty"`
	RestartingAsAdmin bool              `json:"restarting_as_admin"`
	ElevateError      string            `json:"elevate_error,omitempty"`
}

// RunningSession 是一個會話的對外唯讀快照（L1 / SYSTEM / L3）。
//
// ProxyDisplay 僅含 protocol/host/port，絕不含帳密原文。
type RunningSession struct {
	ID           string     `json:"id"`
	AppID        string     `json:"app_id"`
	AppName      string     `json:"app_name"`
	ExePath      string     `json:"exe_path"`
	Mode         string     `json:"mode"`
	ProxyName    string     `json:"proxy_name"`
	ProxyDisplay string     `json:"proxy_display"`
	RootPID      uint32     `json:"root_pid"`
	L3PID        uint32     `json:"l3_pid,omitempty"`
	RuleOnly     bool       `json:"rule_only,omitempty"`
	StartedAt    time.Time  `json:"started_at"`
	ExitedAt     *time.Time `json:"exited_at,omitempty"`
	Running      bool       `json:"running"`
}

// ProbeRequest 是一次繞過探測的請求 DTO。
type ProbeRequest struct {
	AppID                 string   `json:"app_id"`
	Command               []string `json:"command"`
	DurationSec           int      `json:"duration_sec"`
	PollMs                int      `json:"poll_ms"`
	IncludeLoopbackBypass bool     `json:"include_loopback_bypass"`
	// ManualStop 為 true 時改為互動探測：不限秒數，等使用者手動呼叫 CancelBypassProbe 才停止並產出報告。
	ManualStop bool `json:"manual_stop"`
	// InjectionMode 為空或 env_only / arg_only / env_and_arg / auto。
	InjectionMode string `json:"injection_mode"`
	// ExtraArgs 為此次探測臨時附加於命令尾端的參數，不寫回已儲存的軟體設定。
	ExtraArgs []string `json:"extra_args"`
}

// 探測參數邊界。
const (
	DefaultProbeDurationSec = int(probe.DefaultDuration / time.Second)
	MaxProbeDurationSec     = 60
	DefaultProbePollMs      = int(nettable.DefaultPollInterval / time.Millisecond)
	MinProbePollMs          = 10
	MaxProbePollMs          = 1000
)

// SocksProbeTimeout 是 SOCKS5 自檢的逾時。
const SocksProbeTimeout = 5 * time.Second

// sessionWaitInterval 是監看 goroutine 輪詢行程是否退出的間隔。
const sessionWaitInterval = 200 * time.Millisecond
