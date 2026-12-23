package probe

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"proxymanager/internal/jobrunner"
	"proxymanager/internal/nettable"
)

// DefaultDuration is the probe window used when RunConfig.Duration is zero.
// Single source of truth shared with the CLI.
const DefaultDuration = 3 * time.Second

// ProxyURLPlaceholder is the token replaced by the local probe proxy URL in
// launch arguments.
const ProxyURLPlaceholder = jobrunner.ProxyURLPlaceholder

// RunConfig describes one probe run.
type RunConfig struct {
	Command               []string
	Dir                   string
	NoProxy               string
	Env                   map[string]string
	Duration              time.Duration
	PollInterval          time.Duration
	IncludeLoopbackBypass bool
	// ManualStop 啟用互動式探測：忽略 Duration，持續觀測直到呼叫端取消 ctx
	// 才結束並產出完整報告，適合登入／OAuth 等需人工操作的驗證流程。
	ManualStop bool
	// InjectionMode is "", env_only, arg_only, env_and_arg or auto. Empty means
	// env_and_arg when the command carries {{PROXY_URL}}, env_only otherwise.
	InjectionMode string
	// SystemProxyOverride replaces the registry read; nil means read the real
	// Windows system proxy. Offline tests inject a deterministic value here.
	SystemProxyOverride *SystemProxyStatus
}

// Report is the full probe result, ready for JSON serialisation.
type Report struct {
	Verdict          string              `json:"verdict"`
	RecommendedLevel string              `json:"recommended_level"`
	ProxyMechanism   string              `json:"proxy_mechanism"`
	InjectionMode    string              `json:"injection_mode"`
	ProbeHits        int                 `json:"probe_hits"`
	ProbeHitDetails  []Hit               `json:"probe_hit_details"`
	ProxiedTCP       []nettable.TCPEntry `json:"proxied_tcp"`
	SystemProxyTCP   []nettable.TCPEntry `json:"system_proxy_tcp"`
	BypassTCP        []nettable.TCPEntry `json:"bypass_tcp"`
	UDPSockets       []nettable.UDPEntry `json:"udp_sockets"`
	HasUDPActivity   bool                `json:"has_udp_activity"`
	BypassPIDs       []uint32            `json:"bypass_pids"`
	RootPID          uint32              `json:"root_pid"`
	ProbePort        uint16              `json:"probe_port"`
	JobPIDs          []uint32            `json:"job_pids"`
	JobPIDsSeen      []uint32            `json:"job_pids_seen"`
	Command          []string            `json:"command"`
	SystemProxy      SystemProxyStatus   `json:"system_proxy"`
	// Steps 是逐輪時間線；即使手動單輪模式也會有 1 筆，讓前端渲染統一。
	Steps []ProbeStep `json:"steps"`
	// Recommendation 是結構化的最佳推薦配置。
	Recommendation Recommendation `json:"recommendation"`
}

func hasPlaceholder(args []string) bool {
	for _, a := range args {
		if strings.Contains(a, ProxyURLPlaceholder) {
			return true
		}
	}
	return false
}

// ResolveInjectionMode validates cfg.InjectionMode and applies the default
// rule. It is exported for the service layer so the GUI can validate before a
// probe is started.
func ResolveInjectionMode(mode string, command []string) (string, error) {
	m := strings.TrimSpace(mode)
	if m == "" {
		args := command
		if len(args) > 0 {
			args = args[1:]
		}
		if hasPlaceholder(args) {
			return InjectEnvAndArg, nil
		}
		return InjectEnvOnly, nil
	}
	switch m {
	case InjectEnvOnly, InjectArgOnly, InjectEnvAndArg, InjectAuto:
		return m, nil
	default:
		return "", fmt.Errorf("probe: unknown injection mode %q", m)
	}
}

func stepFromReport(rep *Report, stage, addedArg, label string) ProbeStep {
	return ProbeStep{
		Stage:            stage,
		Label:            label,
		AddedArg:         addedArg,
		Verdict:          rep.Verdict,
		ProxyMechanism:   rep.ProxyMechanism,
		ProbeHits:        rep.ProbeHits,
		SystemProxyCount: len(rep.SystemProxyTCP),
		BypassTCPCount:   len(rep.BypassTCP),
		UDPSocketCount:   len(rep.UDPSockets),
	}
}

func stripPlaceholderArgs(command []string) []string {
	out := make([]string, 0, len(command))
	if len(command) == 0 {
		return out
	}
	out = append(out, command[0])
	for _, a := range command[1:] {
		if strings.Contains(a, ProxyURLPlaceholder) {
			continue
		}
		out = append(out, a)
	}
	return out
}

// Run launches the target inside a Job Object behind the local probe proxy,
// observes its network table footprint for Duration (or until ctx is done) and
// returns the classified report. On ctx cancellation the partial report is
// still returned with a nil error.
//
// Cleanup is guaranteed by defer: monitor stop -> runner close (kills the whole
// process tree) -> proxy close, on success, error and cancellation alike.
func Run(ctx context.Context, cfg RunConfig) (*Report, error) {
	if len(cfg.Command) == 0 {
		return nil, errors.New("probe: empty command")
	}
	// Checked before any resource is created, so a blank command never
	// leaves a listener or a job behind.
	if strings.TrimSpace(cfg.Command[0]) == "" {
		return nil, errors.New("probe: blank executable name")
	}
	if cfg.Duration < 0 {
		return nil, errors.New("probe: negative duration")
	}
	if cfg.PollInterval < 0 {
		return nil, errors.New("probe: negative poll interval")
	}
	if cfg.ManualStop && (ctx == nil || ctx.Done() == nil) {
		return nil, errors.New("probe: manual_stop requires a cancellable context")
	}

	effectiveMode, err := ResolveInjectionMode(cfg.InjectionMode, cfg.Command)
	if err != nil {
		return nil, err
	}
	if effectiveMode == InjectAuto {
		if !cfg.ManualStop {
			return runAuto(ctx, cfg)
		}
		// 互動探測僅執行單次啟動，避免要求使用者重複操作登入兩輪；
		// 命令已帶 {{PROXY_URL}} 時同時保留參數與環境變數，否則測環境變數／系統代理。
		if hasPlaceholder(cfg.Command[1:]) {
			effectiveMode = InjectEnvAndArg
		} else {
			effectiveMode = InjectEnvOnly
		}
	}

	rep, err := runSingle(ctx, cfg, effectiveMode)
	if err != nil {
		return nil, err
	}
	stepLabel := "單輪探測：" + effectiveMode
	if cfg.ManualStop {
		stepLabel = "互動探測（手動停止）：" + effectiveMode
	}
	rep.Steps = []ProbeStep{stepFromReport(rep, effectiveMode, "", stepLabel)}
	rep.Recommendation = BuildRecommendation(rep)
	return rep, nil
}

// runAuto 執行智慧逐級探測：第 1 輪純測環境變數／系統代理，
// 必要時自動遞增第 2 輪測試啟動參數。
func runAuto(ctx context.Context, cfg RunConfig) (*Report, error) {
	cfg1 := cfg
	cfg1.InjectionMode = InjectEnvOnly
	// 第 1 輪必須剔除佔位符參數，避免把未展開的字面 {{PROXY_URL}} 傳給程式。
	cfg1.Command = stripPlaceholderArgs(cfg.Command)

	rep1, err := runSingle(ctx, cfg1, InjectEnvOnly)
	if err != nil {
		return nil, err
	}
	steps := []ProbeStep{stepFromReport(rep1, InjectEnvOnly, "", "第 1 輪：環境變數／系統代理檢測")}

	// 早停：使用者取消、已確認吃環境變數、或完全無網路活動。
	if ctx.Err() != nil || rep1.Verdict == VerdictProxiedOnly || rep1.Verdict == VerdictNoNetwork {
		rep1.Steps = steps
		rep1.InjectionMode = InjectAuto
		rep1.Recommendation = BuildRecommendation(rep1)
		return rep1, nil
	}

	mode2 := InjectArgOnly
	if rep1.Verdict == VerdictMixedBypass {
		mode2 = InjectEnvAndArg
	}

	cmd2 := make([]string, 0, len(cfg.Command)+1)
	cmd2 = append(cmd2, cfg.Command...)
	added := ""
	if !hasPlaceholder(cmd2[1:]) {
		cmd2 = append(cmd2, DefaultArgProxyFlag)
		added = DefaultArgProxyFlag
	}

	cfg2 := cfg
	cfg2.Command = cmd2
	cfg2.InjectionMode = mode2

	rep2, err := runSingle(ctx, cfg2, mode2)
	if err != nil {
		return nil, err
	}
	steps = append(steps, stepFromReport(rep2, mode2, added, "第 2 輪：遞增啟動參數（--proxy-server）檢測"))

	main := rep1
	if rep2.Verdict == VerdictProxiedOnly {
		main = rep2
	}
	main.Steps = steps
	main.InjectionMode = InjectAuto
	main.Recommendation = BuildRecommendation(main)
	if main == rep2 && rep1.Verdict == VerdictSystemProxyOnly {
		main.Recommendation.AlsoSupportsSystem = true
		main.Recommendation.Notes = append(main.Recommendation.Notes,
			"此軟體預設也跟隨 Windows 系統代理，若無需指定獨立節點亦可改用原生啟動（SYSTEM）。")
	}
	return main, nil
}

// runSingle 執行單輪探測並回傳未附 Steps／Recommendation 的報告。
func runSingle(ctx context.Context, cfg RunConfig, effectiveMode string) (*Report, error) {
	// Fail before any resource exists, so a misconfigured arg_only probe can
	// never leave a listener or a job behind.
	if effectiveMode == InjectArgOnly && !hasPlaceholder(cfg.Command[1:]) {
		return nil, errors.New("probe: arg_only mode requires {{PROXY_URL}} in command arguments")
	}

	duration := cfg.Duration
	if duration == 0 {
		duration = DefaultDuration
	}
	interval := cfg.PollInterval
	if interval == 0 {
		interval = nettable.DefaultPollInterval
	}

	sysProxy := SystemProxyStatus{Endpoints: []Endpoint{}}
	if cfg.SystemProxyOverride != nil {
		sysProxy = *cfg.SystemProxyOverride
		if sysProxy.Endpoints == nil {
			sysProxy.Endpoints = []Endpoint{}
		}
	} else {
		sysProxy = ReadSystemProxy()
	}

	proxy, err := NewProxyServer("127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("probe: start proxy: %w", err)
	}

	runner, err := jobrunner.Start(jobrunner.LaunchConfig{
		Command:       cfg.Command,
		Dir:           cfg.Dir,
		ProxyURL:      fmt.Sprintf("http://127.0.0.1:%d", proxy.Port()),
		NoProxy:       cfg.NoProxy,
		Env:           cfg.Env,
		SkipEnvProxy:  effectiveMode == InjectArgOnly,
		SkipArgExpand: effectiveMode == InjectEnvOnly,
	})
	if err != nil {
		_ = proxy.Close()
		return nil, err
	}

	monitor := nettable.NewMonitor(runner, nettable.NewWin32TableReader(), interval)
	defer func() {
		monitor.Stop()
		_ = runner.Close()
		_ = proxy.Close()
	}()

	monitor.Start()
	if cfg.ManualStop {
		<-ctx.Done()
	} else {
		timer := time.NewTimer(duration)
		defer timer.Stop()
		select {
		case <-timer.C:
		case <-ctx.Done():
		}
	}
	monitor.Stop()

	snap := monitor.Snapshot()
	cls := Classify(proxy.Hits(), snap.TCPEvents, snap.UDPEvents, proxy.Port(),
		ClassifyOptions{
			TreatLoopbackNonProbeAsBypass: cfg.IncludeLoopbackBypass,
			SystemProxyEndpoints:          sysProxy.Endpoints,
			InjectionMode:                 effectiveMode,
		})

	jobPIDs, err := runner.ListPIDs()
	if err != nil || jobPIDs == nil {
		jobPIDs = []uint32{}
	}

	return &Report{
		Verdict:          cls.Verdict,
		RecommendedLevel: cls.RecommendedLevel,
		ProxyMechanism:   cls.ProxyMechanism,
		InjectionMode:    effectiveMode,
		ProbeHits:        cls.ProbeHits,
		ProbeHitDetails:  cls.ProbeHitDetails,
		ProxiedTCP:       cls.ProxiedTCP,
		SystemProxyTCP:   cls.SystemProxyTCP,
		BypassTCP:        cls.BypassTCP,
		UDPSockets:       cls.UDPSockets,
		HasUDPActivity:   cls.HasUDPActivity,
		BypassPIDs:       cls.BypassPIDs,
		RootPID:          runner.RootPID(),
		ProbePort:        proxy.Port(),
		JobPIDs:          jobPIDs,
		JobPIDsSeen:      snap.JobPIDsSeen,
		Command:          cfg.Command,
		SystemProxy:      sysProxy,
		Steps:            []ProbeStep{},
		Recommendation:   Recommendation{AutoInjectedEnv: []string{}, RecommendedArgs: []string{}, Notes: []string{}},
	}, nil
}
