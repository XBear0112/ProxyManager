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

// RunConfig describes one probe run.
type RunConfig struct {
	Command               []string
	Dir                   string
	NoProxy               string
	Env                   map[string]string
	Duration              time.Duration
	PollInterval          time.Duration
	IncludeLoopbackBypass bool
}

// Report is the full probe result, ready for JSON serialisation.
type Report struct {
	Verdict          string              `json:"verdict"`
	RecommendedLevel string              `json:"recommended_level"`
	ProbeHits        int                 `json:"probe_hits"`
	ProbeHitDetails  []Hit               `json:"probe_hit_details"`
	ProxiedTCP       []nettable.TCPEntry `json:"proxied_tcp"`
	BypassTCP        []nettable.TCPEntry `json:"bypass_tcp"`
	UDPSockets       []nettable.UDPEntry `json:"udp_sockets"`
	HasUDPActivity   bool                `json:"has_udp_activity"`
	BypassPIDs       []uint32            `json:"bypass_pids"`
	RootPID          uint32              `json:"root_pid"`
	ProbePort        uint16              `json:"probe_port"`
	JobPIDs          []uint32            `json:"job_pids"`
	JobPIDsSeen      []uint32            `json:"job_pids_seen"`
	Command          []string            `json:"command"`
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
	duration := cfg.Duration
	if duration == 0 {
		duration = DefaultDuration
	}
	interval := cfg.PollInterval
	if interval == 0 {
		interval = nettable.DefaultPollInterval
	}

	proxy, err := NewProxyServer("127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("probe: start proxy: %w", err)
	}

	runner, err := jobrunner.Start(jobrunner.LaunchConfig{
		Command:  cfg.Command,
		Dir:      cfg.Dir,
		ProxyURL: fmt.Sprintf("http://127.0.0.1:%d", proxy.Port()),
		NoProxy:  cfg.NoProxy,
		Env:      cfg.Env,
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
		ClassifyOptions{TreatLoopbackNonProbeAsBypass: cfg.IncludeLoopbackBypass})

	jobPIDs, err := runner.ListPIDs()
	if err != nil || jobPIDs == nil {
		jobPIDs = []uint32{}
	}

	return &Report{
		Verdict:          cls.Verdict,
		RecommendedLevel: cls.RecommendedLevel,
		ProbeHits:        cls.ProbeHits,
		ProbeHitDetails:  cls.ProbeHitDetails,
		ProxiedTCP:       cls.ProxiedTCP,
		BypassTCP:        cls.BypassTCP,
		UDPSockets:       cls.UDPSockets,
		HasUDPActivity:   cls.HasUDPActivity,
		BypassPIDs:       cls.BypassPIDs,
		RootPID:          runner.RootPID(),
		ProbePort:        proxy.Port(),
		JobPIDs:          jobPIDs,
		JobPIDsSeen:      snap.JobPIDsSeen,
		Command:          cfg.Command,
	}, nil
}
