package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"

	"proxymanager/internal/nettable"
	"proxymanager/internal/probe"
)

func main() {
	duration := flag.Duration("duration", probe.DefaultDuration, "probe window")
	poll := flag.Duration("poll", nettable.DefaultPollInterval, "connection table poll interval")
	loopback := flag.Bool("include-loopback-bypass", false, "count non-probe loopback TCP as bypass")
	mode := flag.String("mode", probe.InjectAuto, "probe injection mode: auto|env_only|arg_only|env_and_arg")
	flag.Parse()

	command := flag.Args()
	if len(command) == 0 {
		fmt.Fprintln(os.Stderr, "l1probe: missing target command; usage: l1probe [flags] -- <cmd> [args...]")
		os.Exit(2)
	}

	report, err := probe.Run(context.Background(), probe.RunConfig{
		Command:               command,
		Duration:              *duration,
		PollInterval:          *poll,
		IncludeLoopbackBypass: *loopback,
		InjectionMode:         *mode,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "l1probe: %v\n", err)
		os.Exit(1)
	}

	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(report); err != nil {
		fmt.Fprintf(os.Stderr, "l1probe: encode report: %v\n", err)
		os.Exit(1)
	}

	fmt.Println()
	fmt.Printf("verdict       : %s (recommended %s)\n", report.Verdict, report.RecommendedLevel)
	fmt.Printf("probe hits    : %d\n", report.ProbeHits)
	fmt.Printf("bypass tcp    : %d\n", len(report.BypassTCP))
	fmt.Printf("udp sockets   : %d\n", len(report.UDPSockets))
	fmt.Printf("steps         : %d\n", len(report.Steps))
	fmt.Printf("recommended mode : %s\n", report.Recommendation.Mode)
	fmt.Printf("recommended args : %v\n", report.Recommendation.RecommendedArgs)
	fmt.Printf("summary       : %s\n", report.Recommendation.Summary)
	for _, ev := range report.BypassTCP {
		fmt.Printf("  BYPASS pid=%d %s -> %s:%d\n", ev.PID, ev.Image, ev.RemoteAddr, ev.RemotePort)
	}
	for _, ev := range report.UDPSockets {
		fmt.Printf("  UDP    pid=%d %s bind %s:%d\n", ev.PID, ev.Image, ev.LocalAddr, ev.LocalPort)
	}
}
