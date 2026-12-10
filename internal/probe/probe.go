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
	// InjectionMode is "", env_only, arg_only or env_and_arg. Empty means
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
	case InjectEnvOnly, InjectArgOnly, InjectEnvAndArg:
		return m, nil
	default:
		return "", fmt.Errorf("probe: unknown injection mode %q", m)
	}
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

	effectiveMode, err := ResolveInjectionMode(cfg.InjectionMode, cfg.Command)
	if err != nil {
		return nil, err
	}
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
	timer := time.NewTimer(duration)
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-ctx.Done():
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
	}, nil
}
