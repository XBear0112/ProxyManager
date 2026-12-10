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
	"proxymanager/internal/nettable"
	"proxymanager/internal/probe"
	"proxymanager/internal/socksprobe"
)

// Version 是本應用的版本字串。
const Version = "0.1.0-m2"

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
	// Quitter 為選填；供 RequestQuit 觸發真正的退出流程（關托盤、關視窗、終止會話）。
	Quitter func(ctx context.Context)
}

// AppInfo 是應用資訊 DTO。
type AppInfo struct {
	Version  string `json:"version"`
	DataPath string `json:"data_path"`
	Platform string `json:"platform"`
}

// RunningSession 是一個 L1 會話的對外唯讀快照。
//
// ProxyDisplay 僅含 protocol/host/port，絕不含帳密原文。
type RunningSession struct {
	ID           string     `json:"id"`
	AppID        string     `json:"app_id"`
	AppName      string     `json:"app_name"`
	ExePath      string     `json:"exe_path"`
	ProxyName    string     `json:"proxy_name"`
	ProxyDisplay string     `json:"proxy_display"`
	RootPID      uint32     `json:"root_pid"`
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
	// InjectionMode 為空或 env_only / arg_only / env_and_arg。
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
