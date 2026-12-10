package main

import (
	"flag"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"proxymanager/internal/probe"
)

// Modes selected by -mode or inferred from the executable file name.
const (
	modeEnv      = "env"
	modeArg      = "arg"
	modeSysProxy = "sysproxy"
	modeDirect   = "direct"
	modeMixed    = "mixed"
)

const (
	dialTimeout = 3 * time.Second
	readTimeout = 3 * time.Second
)

// inferMode maps an executable file name to a mode. An explicit mode always
// wins; "direct-tcp" is accepted as an alias of "direct" so the mixed target
// can spawn a child that only opens the direct TCP connection.
func inferMode(exeName, explicitMode string) string {
	switch strings.ToLower(strings.TrimSpace(explicitMode)) {
	case modeEnv:
		return modeEnv
	case modeArg:
		return modeArg
	case modeSysProxy:
		return modeSysProxy
	case modeDirect, "direct-tcp":
		return modeDirect
	case modeMixed:
		return modeMixed
	}

	name := strings.ToLower(filepath.Base(strings.TrimSpace(exeName)))
	name = strings.TrimSuffix(name, ".exe")
	switch name {
	case "target-env-proxy":
		return modeEnv
	case "target-arg-proxy":
		return modeArg
	case "target-sysproxy":
		return modeSysProxy
	case "target-direct-bypass":
		return modeDirect
	case "target-mixed-child":
		return modeMixed
	}
	// Unknown names fall back to the most common behaviour: honour the proxy
	// environment variables.
	return modeEnv
}

// splitProxyServerArg extracts --proxy-server=URL / --proxy-server URL from
// args and returns the remaining arguments untouched.
func splitProxyServerArg(args []string) (string, []string) {
	proxy := ""
	rest := make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		a := args[i]
		if strings.HasPrefix(a, "--proxy-server=") {
			proxy = strings.TrimSpace(a[len("--proxy-server="):])
			continue
		}
		if a == "--proxy-server" && i+1 < len(args) {
			proxy = strings.TrimSpace(args[i+1])
			i++
			continue
		}
		rest = append(rest, a)
	}
	return proxy, rest
}

func envProxy() string {
	for _, k := range []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"} {
		if v := strings.TrimSpace(os.Getenv(k)); v != "" {
			return v
		}
	}
	return ""
}

func normalizeProxy(raw string) string {
	if raw == "" {
		return ""
	}
	if !strings.Contains(raw, "://") {
		return "http://" + raw
	}
	return raw
}

// httpVia opens a TCP connection (to the proxy when proxyURL is set, otherwise
// straight to the target) and keeps it open for hold so a network-table poller
// can observe it.
func httpVia(rawURL, proxyURL string, hold time.Duration) {
	target, err := url.Parse(rawURL)
	if err != nil {
		fmt.Println("status: bad -url:", err)
		return
	}
	host := target.Host
	if target.Port() == "" {
		if target.Scheme == "https" {
			host = net.JoinHostPort(host, "443")
		} else {
			host = net.JoinHostPort(host, "80")
		}
	}

	dialAddr := host
	requestURI := target.RequestURI()
	if proxyURL != "" {
		pu, err := url.Parse(proxyURL)
		if err != nil {
			fmt.Println("status: bad proxy url:", err)
			return
		}
		dialAddr = pu.Host
		requestURI = rawURL
		fmt.Println("status: via proxy", dialAddr, "->", rawURL)
	} else {
		fmt.Println("status: direct", dialAddr)
	}

	conn, err := net.DialTimeout("tcp", dialAddr, dialTimeout)
	if err != nil {
		fmt.Println("status: dial failed:", err)
		time.Sleep(hold)
		return
	}
	defer conn.Close()

	_ = conn.SetDeadline(time.Now().Add(readTimeout))
	fmt.Fprintf(conn, "GET %s HTTP/1.1\r\nHost: %s\r\nProxy-Connection: keep-alive\r\n\r\n", requestURI, target.Host)
	_, _ = io.Copy(io.Discard, io.LimitReader(conn, 512))
	_ = conn.SetDeadline(time.Time{})

	time.Sleep(hold)
	fmt.Println("status: http done")
}

func directBypass(tcpAddr, udpAddr string, hold time.Duration, tcpOnly bool) {
	conn, err := net.DialTimeout("tcp", tcpAddr, dialTimeout)
	if err != nil {
		fmt.Println("status: direct tcp failed:", err)
	} else {
		fmt.Println("status: direct tcp", tcpAddr)
		defer conn.Close()
	}

	// -mode=direct-tcp opens the direct TCP connection only, so a mixed probe
	// sees exactly one bypass TCP entry and no UDP socket from the child.
	if tcpOnly {
		time.Sleep(hold)
		return
	}

	pc, err := net.ListenPacket("udp", "0.0.0.0:0")
	if err != nil {
		fmt.Println("status: udp socket failed:", err)
	} else {
		defer pc.Close()
		ua, err := net.ResolveUDPAddr("udp", udpAddr)
		if err != nil {
			fmt.Println("status: bad -direct-udp:", err)
		} else if _, err := pc.WriteTo([]byte("ping"), ua); err != nil {
			fmt.Println("status: udp send failed:", err)
		} else {
			fmt.Println("status: direct udp", udpAddr)
		}
	}

	time.Sleep(hold)
}

func main() {
	proxyArg, rest := splitProxyServerArg(os.Args[1:])

	fs := flag.NewFlagSet("probetarget", flag.ContinueOnError)
	mode := fs.String("mode", "", "env|arg|sysproxy|direct|mixed (default: infer from file name)")
	targetURL := fs.String("url", "http://example.com/", "URL to request")
	directTCP := fs.String("direct-tcp", "1.1.1.1:80", "direct TCP target")
	directUDP := fs.String("direct-udp", "1.1.1.1:53", "direct UDP target")
	hold := fs.Duration("hold", 1500*time.Millisecond, "keep connections open for this long")
	if err := fs.Parse(rest); err != nil {
		fmt.Println("status: flag error:", err)
		os.Exit(2)
	}

	exe, err := os.Executable()
	if err != nil {
		exe = os.Args[0]
	}
	effective := inferMode(exe, *mode)
	tcpOnly := strings.EqualFold(strings.TrimSpace(*mode), "direct-tcp")
	fmt.Println("status: mode", effective, "exe", filepath.Base(exe))

	switch effective {
	case modeEnv:
		httpVia(*targetURL, normalizeProxy(envProxy()), *hold)
	case modeArg:
		// Environment proxies are deliberately ignored here.
		httpVia(*targetURL, normalizeProxy(proxyArg), *hold)
	case modeSysProxy:
		// Environment proxies and --proxy-server are deliberately ignored here.
		status := probe.ReadSystemProxy()
		if status.Enabled && len(status.Endpoints) > 0 {
			ep := status.Endpoints[0]
			httpVia(*targetURL, "http://"+net.JoinHostPort(ep.Host, fmt.Sprint(ep.Port)), *hold)
		} else {
			fmt.Println("status: system proxy disabled")
			httpVia(*targetURL, "", *hold)
		}
	case modeDirect:
		directBypass(*directTCP, *directUDP, *hold, tcpOnly)
	case modeMixed:
		child := exec.Command(exe,
			"-mode=direct-tcp",
			"-direct-tcp="+*directTCP,
			"-hold="+hold.String(),
		)
		child.Stdout = os.Stdout
		if err := child.Start(); err != nil {
			fmt.Println("status: child start failed:", err)
		}
		httpVia(*targetURL, normalizeProxy(envProxy()), *hold)
		if child.Process != nil {
			_ = child.Wait()
		}
	}
	fmt.Println("status: exit")
}
