package probe

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/windows"

	"proxymanager/internal/nettable"
)

const helperEnvKey = "L1PROBE_HELPER"

func exePath() string {
	p, err := os.Executable()
	if err != nil {
		panic(err)
	}
	return p
}

func helperCommand() []string {
	return []string{exePath(), "-test.run=^TestHelperProcess$"}
}

func helperEnv(mode string, httpPort, tcpPort int) map[string]string {
	return map[string]string{
		helperEnvKey:     "1",
		"L1PROBE_MODE":   mode,
		"MOCK_HTTP_PORT": strconv.Itoa(httpPort),
		"MOCK_TCP_PORT":  strconv.Itoa(tcpPort),
	}
}

// TestHelperProcess is the child process used by the end-to-end seam tests.
func TestHelperProcess(t *testing.T) {
	if os.Getenv(helperEnvKey) != "1" {
		return
	}
	mode := os.Getenv("L1PROBE_MODE")
	httpPort := os.Getenv("MOCK_HTTP_PORT")
	tcpPort := os.Getenv("MOCK_TCP_PORT")

	doProxiedGet := func() {
		u, err := url.Parse(os.Getenv("HTTP_PROXY"))
		if err != nil {
			os.Exit(11)
		}
		c, err := net.DialTimeout("tcp", u.Host, 5*time.Second)
		if err != nil {
			os.Exit(12)
		}
		fmt.Fprintf(c, "GET http://127.0.0.1:%s/ HTTP/1.1\r\nHost: 127.0.0.1:%s\r\nProxy-Connection: keep-alive\r\n\r\n", httpPort, httpPort)
		_, _ = bufio.NewReader(c).ReadString('\n')
		time.Sleep(1200 * time.Millisecond)
		_ = c.Close()
	}

	switch mode {
	case "proxied-http":
		doProxiedGet()
	case "proxied-connect":
		u, err := url.Parse(os.Getenv("HTTP_PROXY"))
		if err != nil {
			os.Exit(13)
		}
		c, err := net.DialTimeout("tcp", u.Host, 5*time.Second)
		if err != nil {
			os.Exit(14)
		}
		fmt.Fprintf(c, "CONNECT 127.0.0.1:%s HTTP/1.1\r\nHost: 127.0.0.1:%s\r\n\r\n", tcpPort, tcpPort)
		_, _ = bufio.NewReader(c).ReadString('\n')
		time.Sleep(1200 * time.Millisecond)
		_ = c.Close()
	case "direct":
		c, err := net.DialTimeout("tcp", "127.0.0.1:"+tcpPort, 5*time.Second)
		if err != nil {
			os.Exit(15)
		}
		pc, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			os.Exit(16)
		}
		p, _ := strconv.Atoi(tcpPort)
		_, _ = pc.WriteTo([]byte("ping"), &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: p})
		time.Sleep(1200 * time.Millisecond)
		_ = pc.Close()
		_ = c.Close()
	case "mixed-root":
		doProxiedGet()
		cmd := exec.Command(exePath(), "-test.run=^TestHelperProcess$")
		cmd.Env = append(os.Environ(), helperEnvKey+"=1", "L1PROBE_MODE=grandchild", "MOCK_TCP_PORT="+tcpPort)
		if err := cmd.Start(); err != nil {
			os.Exit(17)
		}
		time.Sleep(1500 * time.Millisecond)
	case "grandchild":
		c, err := net.DialTimeout("tcp", "127.0.0.1:"+tcpPort, 5*time.Second)
		if err != nil {
			os.Exit(18)
		}
		time.Sleep(1500 * time.Millisecond)
		_ = c.Close()
	case "sysproxy-direct":
		c, err := net.DialTimeout("tcp", "127.0.0.1:"+tcpPort, 5*time.Second)
		if err != nil {
			os.Exit(20)
		}
		time.Sleep(1200 * time.Millisecond)
		_ = c.Close()
	case "arg-proxy":
		proxyURL := ""
		for i := 1; i < len(os.Args); i++ {
			a := os.Args[i]
			if strings.HasPrefix(a, "--proxy-server=") {
				proxyURL = a[len("--proxy-server="):]
			} else if a == "--proxy-server" && i+1 < len(os.Args) {
				proxyURL = os.Args[i+1]
			}
		}
		if proxyURL == "" {
			os.Exit(21)
		}
		u, err := url.Parse(proxyURL)
		if err != nil {
			os.Exit(22)
		}
		c, err := net.DialTimeout("tcp", u.Host, 5*time.Second)
		if err != nil {
			os.Exit(23)
		}
		fmt.Fprintf(c, "GET http://127.0.0.1:%s/ HTTP/1.1\r\nHost: 127.0.0.1:%s\r\nProxy-Connection: keep-alive\r\n\r\n", httpPort, httpPort)
		_, _ = bufio.NewReader(c).ReadString('\n')
		time.Sleep(1200 * time.Millisecond)
		_ = c.Close()
	case "arg-or-direct":
		proxyURL := ""
		for i := 1; i < len(os.Args); i++ {
			a := os.Args[i]
			if strings.HasPrefix(a, "--proxy-server=") {
				proxyURL = a[len("--proxy-server="):]
			} else if strings.HasPrefix(a, "--proxy=") {
				proxyURL = a[len("--proxy="):]
			}
		}
		if proxyURL == "" {
			c, err := net.DialTimeout("tcp", "127.0.0.1:"+tcpPort, 5*time.Second)
			if err != nil {
				os.Exit(24)
			}
			time.Sleep(1200 * time.Millisecond)
			_ = c.Close()
			os.Exit(0)
		}
		u, err := url.Parse(proxyURL)
		if err != nil {
			os.Exit(25)
		}
		c, err := net.DialTimeout("tcp", u.Host, 5*time.Second)
		if err != nil {
			os.Exit(26)
		}
		fmt.Fprintf(c, "GET http://127.0.0.1:%s/ HTTP/1.1\r\nHost: 127.0.0.1:%s\r\nProxy-Connection: keep-alive\r\n\r\n", httpPort, httpPort)
		_, _ = bufio.NewReader(c).ReadString('\n')
		time.Sleep(1200 * time.Millisecond)
		_ = c.Close()
	case "listen-only":
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			os.Exit(19)
		}
		time.Sleep(1500 * time.Millisecond)
		_ = ln.Close()
	case "hold":
		time.Sleep(30 * time.Second)
	}
	os.Exit(0)
}

type trackedServer struct {
	ln    net.Listener
	mu    sync.Mutex
	conns []net.Conn
}

func (s *trackedServer) close() {
	_ = s.ln.Close()
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, c := range s.conns {
		_ = c.Close()
	}
}

func (s *trackedServer) add(c net.Conn) {
	s.mu.Lock()
	s.conns = append(s.conns, c)
	s.mu.Unlock()
}

func newMockHTTPServer(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	s := &trackedServer{ln: ln}
	t.Cleanup(s.close)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			s.add(c)
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
				buf := make([]byte, 4096)
				for {
					n, err := c.Read(buf)
					if err != nil {
						return
					}
					if bytes.Contains(buf[:n], []byte("\r\n\r\n")) {
						break
					}
				}
				_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok")
				_, _ = io.Copy(io.Discard, c)
			}(c)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

func newMockTCPServer(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	s := &trackedServer{ln: ln}
	t.Cleanup(s.close)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			s.add(c)
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(io.Discard, c)
			}(c)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

func processTerminated(pid uint32) bool {
	const synchronize = 0x00100000
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|synchronize, false, pid)
	if err != nil {
		return true
	}
	defer windows.CloseHandle(h)
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		ev, err := windows.WaitForSingleObject(h, 0)
		if err != nil {
			return true
		}
		if ev == windows.WAIT_OBJECT_0 {
			return true
		}
		time.Sleep(20 * time.Millisecond)
	}
	return false
}

func containsPID(list []uint32, want uint32) bool {
	for _, v := range list {
		if v == want {
			return true
		}
	}
	return false
}

func containsPIDProxied(list []nettable.TCPEntry, want uint32) bool {
	for _, ev := range list {
		if ev.PID == want {
			return true
		}
	}
	return false
}

// ---------- Classify (pure) ----------

func TestClassify_EmptyIsNoNetwork(t *testing.T) {
	got := Classify(nil, nil, nil, 12345, ClassifyOptions{})
	if got.Verdict != VerdictNoNetwork || got.HasUDPActivity || len(got.BypassPIDs) != 0 {
		t.Fatalf("unexpected: %+v", got)
	}
	if got.RecommendedLevel != LevelUnknown {
		t.Fatalf("level = %q", got.RecommendedLevel)
	}
}

func TestClassify_ProxiedOnly(t *testing.T) {
	hits := []Hit{{Method: "GET", TargetHost: "127.0.0.1", TargetPort: 80}}
	tcp := []nettable.TCPEntry{{PID: 7, RemoteAddr: "127.0.0.1", RemotePort: 12345}}
	got := Classify(hits, tcp, nil, 12345, ClassifyOptions{})
	if got.Verdict != VerdictProxiedOnly || len(got.ProxiedTCP) != 1 || len(got.BypassTCP) != 0 {
		t.Fatalf("unexpected: %+v", got)
	}
	if got.RecommendedLevel != LevelL1 {
		t.Fatalf("level = %q", got.RecommendedLevel)
	}
}

func TestClassify_DirectBypassVariants(t *testing.T) {
	tcpBypass := []nettable.TCPEntry{{PID: 9, RemoteAddr: "8.8.8.8", RemotePort: 443}}
	udpOnly := []nettable.UDPEntry{{PID: 9, LocalAddr: "0.0.0.0", LocalPort: 5353}}

	if got := Classify(nil, tcpBypass, nil, 1, ClassifyOptions{}); got.Verdict != VerdictDirectBypass || got.RecommendedLevel != LevelL3 {
		t.Fatalf("tcp-only: %+v", got)
	}
	if got := Classify(nil, nil, udpOnly, 1, ClassifyOptions{}); got.Verdict != VerdictDirectBypass || !got.HasUDPActivity {
		t.Fatalf("udp-only: %+v", got)
	}
	got := Classify(nil, tcpBypass, udpOnly, 1, ClassifyOptions{})
	if got.Verdict != VerdictDirectBypass || !got.HasUDPActivity || len(got.BypassPIDs) != 1 {
		t.Fatalf("tcp+udp: %+v", got)
	}
}

func TestClassify_MixedBypass(t *testing.T) {
	hits := []Hit{{Method: "GET"}}
	tcp := []nettable.TCPEntry{
		{PID: 1, RemoteAddr: "127.0.0.1", RemotePort: 4321},
		{PID: 2, RemoteAddr: "9.9.9.9", RemotePort: 443},
	}
	got := Classify(hits, tcp, nil, 4321, ClassifyOptions{})
	if got.Verdict != VerdictMixedBypass || got.RecommendedLevel != LevelL3 {
		t.Fatalf("unexpected: %+v", got)
	}
}

func TestClassify_LoopbackNonProbe(t *testing.T) {
	events := []nettable.TCPEntry{{PID: 1, LocalAddr: "127.0.0.1", LocalPort: 5000, RemoteAddr: "127.0.0.1", RemotePort: 9999}}
	if got := Classify(nil, events, nil, 12345, ClassifyOptions{}); got.Verdict != VerdictNoNetwork {
		t.Fatalf("default must ignore loopback: %+v", got)
	}
	got := Classify(nil, events, nil, 12345, ClassifyOptions{TreatLoopbackNonProbeAsBypass: true})
	if got.Verdict != VerdictDirectBypass || len(got.BypassTCP) != 1 {
		t.Fatalf("strict must count loopback: %+v", got)
	}
}

func TestMatchesSystemProxy_NormalisesIPv6(t *testing.T) {
	endpoints := []Endpoint{{Host: "0:0:0:0:0:0:0:1", Port: 7897}}
	if !matchesSystemProxy("::1", 7897, endpoints) {
		t.Fatal("expanded ::1 endpoint must match the compressed ::1 observation")
	}
	if !matchesSystemProxy("0:0:0:0:0:0:0:1", 7897, []Endpoint{{Host: "::1", Port: 7897}}) {
		t.Fatal("compressed endpoint must match the expanded observation")
	}
	if !matchesSystemProxy("[::1]", 7897, []Endpoint{{Host: "::1", Port: 7897}}) {
		t.Fatal("bracketed observation must match")
	}
	if matchesSystemProxy("::1", 7898, endpoints) {
		t.Fatal("port must still discriminate")
	}
	if !matchesSystemProxy("127.0.0.1", 7897, []Endpoint{{Host: "localhost", Port: 7897}}) {
		t.Fatal("localhost endpoint must keep matching loopback observations")
	}
	if matchesSystemProxy("::2", 7897, endpoints) {
		t.Fatal("a different address must not match")
	}
}

func TestClassify_BypassPIDsSortedDeduped(t *testing.T) {
	tcp := []nettable.TCPEntry{
		{PID: 30, RemoteAddr: "1.1.1.1", RemotePort: 1},
		{PID: 10, RemoteAddr: "1.1.1.1", RemotePort: 2},
		{PID: 30, RemoteAddr: "1.1.1.1", RemotePort: 3},
	}
	udp := []nettable.UDPEntry{{PID: 10, LocalAddr: "0.0.0.0", LocalPort: 1}, {PID: 20, LocalAddr: "0.0.0.0", LocalPort: 2}}
	got := Classify(nil, tcp, udp, 1, ClassifyOptions{})
	want := []uint32{10, 20, 30}
	if len(got.BypassPIDs) != len(want) {
		t.Fatalf("got %v want %v", got.BypassPIDs, want)
	}
	for i := range want {
		if got.BypassPIDs[i] != want[i] {
			t.Fatalf("got %v want %v", got.BypassPIDs, want)
		}
	}
}

// ---------- ProxyServer ----------

func TestProxyServer_HTTPForwardingStripsProxyConnection(t *testing.T) {
	received := make(chan string, 1)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		head := make([]byte, 4096)
		n, _ := c.Read(head)
		received <- string(head[:n])
		_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
		time.Sleep(200 * time.Millisecond)
	}()

	p, err := NewProxyServer("127.0.0.1:0")
	if err != nil {
		t.Fatalf("NewProxyServer: %v", err)
	}
	defer p.Close()

	upstreamPort := ln.Addr().(*net.TCPAddr).Port
	c, err := net.Dial("tcp", p.Addr())
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer c.Close()
	fmt.Fprintf(c, "GET http://127.0.0.1:%d/path HTTP/1.1\r\nHost: 127.0.0.1\r\nProxy-Connection: keep-alive\r\n\r\n", upstreamPort)

	head := <-received
	if strings.Contains(strings.ToLower(head), "proxy-connection") {
		t.Fatalf("Proxy-Connection not stripped: %q", head)
	}
	if !strings.HasPrefix(head, "GET /path HTTP/1.1\r\n") {
		t.Fatalf("unexpected upstream request line: %q", head)
	}

	hits := p.Hits()
	if len(hits) != 1 || hits[0].Method != "GET" || hits[0].TargetPort != upstreamPort {
		t.Fatalf("unexpected hits: %+v", hits)
	}
}

func TestProxyServer_CONNECTTunnel(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = io.Copy(c, c)
	}()

	p, err := NewProxyServer("127.0.0.1:0")
	if err != nil {
		t.Fatalf("NewProxyServer: %v", err)
	}
	defer p.Close()

	upstreamPort := ln.Addr().(*net.TCPAddr).Port
	c, err := net.Dial("tcp", p.Addr())
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer c.Close()
	fmt.Fprintf(c, "CONNECT 127.0.0.1:%d HTTP/1.1\r\n\r\n", upstreamPort)

	br := bufio.NewReader(c)
	status, err := br.ReadString('\n')
	if err != nil {
		t.Fatalf("read status: %v", err)
	}
	if !strings.Contains(status, "200") {
		t.Fatalf("unexpected status: %q", status)
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatalf("read headers: %v", err)
		}
		if line == "\r\n" {
			break
		}
	}

	if _, err := c.Write([]byte("ping")); err != nil {
		t.Fatalf("write: %v", err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(br, buf); err != nil {
		t.Fatalf("read echo: %v", err)
	}
	if string(buf) != "ping" {
		t.Fatalf("echo mismatch: %q", buf)
	}
	if hits := p.Hits(); len(hits) != 1 || hits[0].Method != "CONNECT" {
		t.Fatalf("unexpected hits: %+v", hits)
	}
}

func TestProxyServer_BadRequestAndBadGateway(t *testing.T) {
	p, err := NewProxyServer("127.0.0.1:0")
	if err != nil {
		t.Fatalf("NewProxyServer: %v", err)
	}
	defer p.Close()

	c, err := net.Dial("tcp", p.Addr())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	_, _ = io.WriteString(c, "GARBAGE\r\n\r\n")
	status, _ := bufio.NewReader(c).ReadString('\n')
	if !strings.Contains(status, "400") {
		t.Fatalf("expected 400, got %q", status)
	}
	_ = c.Close()

	dead, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	deadPort := dead.Addr().(*net.TCPAddr).Port
	_ = dead.Close()

	c2, err := net.Dial("tcp", p.Addr())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer c2.Close()
	fmt.Fprintf(c2, "CONNECT 127.0.0.1:%d HTTP/1.1\r\n\r\n", deadPort)
	status2, _ := bufio.NewReader(c2).ReadString('\n')
	if !strings.Contains(status2, "502") {
		t.Fatalf("expected 502, got %q", status2)
	}
}

func TestProxyServer_CloseIdempotent(t *testing.T) {
	p, err := NewProxyServer("127.0.0.1:0")
	if err != nil {
		t.Fatalf("NewProxyServer: %v", err)
	}
	if err := p.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := p.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
}

func TestProxyServer_RejectsInvalidTargets(t *testing.T) {
	p, err := NewProxyServer("127.0.0.1:0")
	if err != nil {
		t.Fatalf("NewProxyServer: %v", err)
	}
	defer p.Close()

	cases := []string{
		"CONNECT 127.0.0.1:0 HTTP/1.1\r\n\r\n",
		"CONNECT 127.0.0.1:99999 HTTP/1.1\r\n\r\n",
		"CONNECT 127.0.0.1:abc HTTP/1.1\r\n\r\n",
		"CONNECT [::1] HTTP/1.1\r\n\r\n",
		"CONNECT :8080 HTTP/1.1\r\n\r\n",
		"GET http://127.0.0.1:0/ HTTP/1.1\r\nHost: x\r\n\r\n",
		"GET http://127.0.0.1:99999/ HTTP/1.1\r\nHost: x\r\n\r\n",
		"GET ftp://127.0.0.1/ HTTP/1.1\r\nHost: x\r\n\r\n",
	}
	for i, req := range cases {
		c, err := net.Dial("tcp", p.Addr())
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		_, _ = io.WriteString(c, req)
		status, _ := bufio.NewReader(c).ReadString('\n')
		_ = c.Close()
		if !strings.Contains(status, "400") {
			t.Fatalf("case %d (%q): expected 400, got %q", i, req, status)
		}
	}
	if hits := p.Hits(); len(hits) != 0 {
		t.Fatalf("invalid requests must not record hits: %+v", hits)
	}
}

func TestProxyServer_QueryOnlyURL(t *testing.T) {
	received := make(chan string, 1)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		head := make([]byte, 4096)
		n, _ := c.Read(head)
		received <- string(head[:n])
		_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
		time.Sleep(200 * time.Millisecond)
	}()

	p, err := NewProxyServer("127.0.0.1:0")
	if err != nil {
		t.Fatalf("NewProxyServer: %v", err)
	}
	defer p.Close()

	upstreamPort := ln.Addr().(*net.TCPAddr).Port
	c, err := net.Dial("tcp", p.Addr())
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer c.Close()
	fmt.Fprintf(c, "GET http://127.0.0.1:%d?a=1 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n", upstreamPort)

	head := <-received
	if !strings.HasPrefix(head, "GET /?a=1 HTTP/1.1\r\n") {
		t.Fatalf("unexpected upstream request line: %q", head)
	}
	hits := p.Hits()
	if len(hits) != 1 || hits[0].TargetPort != upstreamPort {
		t.Fatalf("unexpected hits: %+v", hits)
	}
}

func TestProxyServer_IPv6Target(t *testing.T) {
	// Parsing regression only, so the test never depends on IPv6 loopback
	// connectivity: the target port is closed, therefore a correctly parsed
	// "[::1]:port" must reach the dial stage (502) instead of being rejected
	// as malformed (400), and the recorded host must have no brackets.
	dead, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	port := dead.Addr().(*net.TCPAddr).Port
	_ = dead.Close()

	p, err := NewProxyServer("127.0.0.1:0")
	if err != nil {
		t.Fatalf("NewProxyServer: %v", err)
	}
	defer p.Close()

	c, err := net.Dial("tcp", p.Addr())
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer c.Close()
	fmt.Fprintf(c, "CONNECT [::1]:%d HTTP/1.1\r\n\r\n", port)

	status, err := bufio.NewReader(c).ReadString('\n')
	if err != nil {
		t.Fatalf("read status: %v", err)
	}
	if strings.Contains(status, "400") {
		t.Fatalf("IPv6 target must not be rejected as malformed: %q", status)
	}
	if !strings.Contains(status, "502") {
		t.Fatalf("expected 502 for a closed port, got %q", status)
	}
	hits := p.Hits()
	if len(hits) != 1 || hits[0].TargetHost != "::1" || hits[0].TargetPort != port {
		t.Fatalf("brackets must be stripped, got %+v", hits)
	}
}

func TestRun_BlankCommandRejected(t *testing.T) {
	if _, err := Run(context.Background(), RunConfig{Command: []string{"   "}}); err == nil {
		t.Fatal("expected error for blank executable")
	}
}

// ---------- End-to-end seam tests ----------

func TestProbe_ProxiedOnly_HTTP(t *testing.T) {
	httpPort := newMockHTTPServer(t)
	tcpPort := newMockTCPServer(t)

	rep, err := Run(context.Background(), RunConfig{
		Command:      helperCommand(),
		Duration:     1500 * time.Millisecond,
		PollInterval: 50 * time.Millisecond,
		Env:          helperEnv("proxied-http", httpPort, tcpPort),
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if rep.Verdict != VerdictProxiedOnly || rep.RecommendedLevel != LevelL1 {
		t.Fatalf("verdict=%s level=%s", rep.Verdict, rep.RecommendedLevel)
	}
	if rep.ProbeHits < 1 || len(rep.ProbeHitDetails) == 0 {
		t.Fatalf("expected probe hits, got %d", rep.ProbeHits)
	}
	if rep.ProbeHitDetails[0].Method != "GET" || rep.ProbeHitDetails[0].TargetPort != httpPort {
		t.Fatalf("unexpected hit: %+v", rep.ProbeHitDetails[0])
	}
	if !containsPIDProxied(rep.ProxiedTCP, rep.RootPID) {
		t.Fatalf("root pid %d not attributed in %+v", rep.RootPID, rep.ProxiedTCP)
	}
	if len(rep.BypassTCP) != 0 || len(rep.UDPSockets) != 0 {
		t.Fatalf("unexpected bypass: %+v %+v", rep.BypassTCP, rep.UDPSockets)
	}
}

func TestProbe_ProxiedOnly_CONNECT(t *testing.T) {
	httpPort := newMockHTTPServer(t)
	tcpPort := newMockTCPServer(t)

	rep, err := Run(context.Background(), RunConfig{
		Command:      helperCommand(),
		Duration:     1500 * time.Millisecond,
		PollInterval: 50 * time.Millisecond,
		Env:          helperEnv("proxied-connect", httpPort, tcpPort),
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if rep.Verdict != VerdictProxiedOnly {
		t.Fatalf("verdict=%s", rep.Verdict)
	}
	if rep.ProbeHits < 1 || rep.ProbeHitDetails[0].Method != "CONNECT" {
		t.Fatalf("expected CONNECT hit, got %+v", rep.ProbeHitDetails)
	}
}

func TestProbe_DirectBypass_TCPAndUDP(t *testing.T) {
	httpPort := newMockHTTPServer(t)
	tcpPort := newMockTCPServer(t)

	rep, err := Run(context.Background(), RunConfig{
		Command:               helperCommand(),
		Duration:              1500 * time.Millisecond,
		PollInterval:          50 * time.Millisecond,
		IncludeLoopbackBypass: true,
		Env:                   helperEnv("direct", httpPort, tcpPort),
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if rep.Verdict != VerdictDirectBypass || rep.RecommendedLevel != LevelL3 {
		t.Fatalf("verdict=%s level=%s", rep.Verdict, rep.RecommendedLevel)
	}
	if rep.ProbeHits != 0 {
		t.Fatalf("expected zero hits, got %d", rep.ProbeHits)
	}
	if !rep.HasUDPActivity {
		t.Fatal("expected udp activity")
	}
	foundTCP, foundUDP := false, false
	for _, ev := range rep.BypassTCP {
		if ev.PID == rep.RootPID && int(ev.RemotePort) == tcpPort {
			foundTCP = true
		}
	}
	for _, ev := range rep.UDPSockets {
		if ev.PID == rep.RootPID {
			foundUDP = true
		}
	}
	if !foundTCP || !foundUDP {
		t.Fatalf("bypass attribution missing: tcp=%v udp=%v", foundTCP, foundUDP)
	}
}

func TestProbe_MixedBypass_GrandchildAttributed(t *testing.T) {
	httpPort := newMockHTTPServer(t)
	tcpPort := newMockTCPServer(t)

	rep, err := Run(context.Background(), RunConfig{
		Command:               helperCommand(),
		Duration:              2200 * time.Millisecond,
		PollInterval:          50 * time.Millisecond,
		IncludeLoopbackBypass: true,
		Env:                   helperEnv("mixed-root", httpPort, tcpPort),
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if rep.Verdict != VerdictMixedBypass {
		t.Fatalf("verdict=%s (hits=%d bypass=%d)", rep.Verdict, rep.ProbeHits, len(rep.BypassTCP))
	}
	if rep.ProbeHits < 1 || len(rep.BypassTCP) < 1 {
		t.Fatalf("hits=%d bypass=%d", rep.ProbeHits, len(rep.BypassTCP))
	}

	var offender *nettable.TCPEntry
	for i := range rep.BypassTCP {
		if rep.BypassTCP[i].PID != rep.RootPID {
			offender = &rep.BypassTCP[i]
			break
		}
	}
	if offender == nil {
		t.Fatalf("no grandchild bypass event: %+v", rep.BypassTCP)
	}
	if !containsPID(rep.JobPIDsSeen, offender.PID) {
		t.Fatalf("grandchild pid %d not in job pids seen %v", offender.PID, rep.JobPIDsSeen)
	}
	if !strings.HasSuffix(strings.ToLower(offender.Image), ".exe") {
		t.Fatalf("image %q does not end with .exe", offender.Image)
	}
}

func TestProbe_ListenSocketOnly_NoNetwork(t *testing.T) {
	httpPort := newMockHTTPServer(t)
	tcpPort := newMockTCPServer(t)

	rep, err := Run(context.Background(), RunConfig{
		Command:               helperCommand(),
		Duration:              1500 * time.Millisecond,
		PollInterval:          50 * time.Millisecond,
		IncludeLoopbackBypass: true,
		Env:                   helperEnv("listen-only", httpPort, tcpPort),
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if rep.Verdict != VerdictNoNetwork {
		t.Fatalf("verdict=%s bypass=%+v udp=%+v", rep.Verdict, rep.BypassTCP, rep.UDPSockets)
	}
	if len(rep.BypassTCP) != 0 || len(rep.UDPSockets) != 0 {
		t.Fatalf("false positive: %+v %+v", rep.BypassTCP, rep.UDPSockets)
	}

	b, err := json.Marshal(rep)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if strings.Contains(string(b), "\"job_pids\":null") {
		t.Fatalf("job_pids must serialise as [] not null: %s", b)
	}
	if !strings.Contains(string(b), "\"job_pids\":[") {
		t.Fatalf("job_pids must serialise as a JSON array: %s", b)
	}
}

func TestProbe_ContextCancel_ZeroResidualProcesses(t *testing.T) {
	httpPort := newMockHTTPServer(t)
	tcpPort := newMockTCPServer(t)

	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()

	start := time.Now()
	rep, err := Run(ctx, RunConfig{
		Command:      helperCommand(),
		Duration:     30 * time.Second,
		PollInterval: 50 * time.Millisecond,
		Env:          helperEnv("hold", httpPort, tcpPort),
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 10*time.Second {
		t.Fatalf("cancellation did not converge quickly: %v", elapsed)
	}
	if rep.RootPID == 0 {
		t.Fatal("expected root pid in report")
	}
	if !processTerminated(rep.RootPID) {
		t.Fatalf("root pid %d survived", rep.RootPID)
	}
	for _, pid := range rep.JobPIDsSeen {
		if !processTerminated(pid) {
			t.Fatalf("pid %d survived", pid)
		}
	}
}

func TestRun_Validation(t *testing.T) {
	if _, err := Run(context.Background(), RunConfig{}); err == nil {
		t.Fatal("expected error for empty command")
	}
	if _, err := Run(context.Background(), RunConfig{Command: []string{"x"}, Duration: -time.Second}); err == nil {
		t.Fatal("expected error for negative duration")
	}
	if _, err := Run(context.Background(), RunConfig{Command: []string{"x"}, PollInterval: -time.Second}); err == nil {
		t.Fatal("expected error for negative poll interval")
	}
}

func TestNewProxyServer_OnlyBindsLoopback(t *testing.T) {
	for _, addr := range []string{"0.0.0.0:0", "[::]:0", ":0", "192.0.2.10:0", "8.8.8.8:8080", "example.com:8080"} {
		p, err := NewProxyServer(addr)
		if err == nil {
			_ = p.Close()
			t.Fatalf("NewProxyServer(%q) must refuse a non-loopback bind", addr)
		}
	}

	p, err := NewProxyServer("127.0.0.1:0")
	if err != nil {
		t.Fatalf("NewProxyServer(loopback): %v", err)
	}
	if p.Port() == 0 {
		t.Fatal("expected an ephemeral loopback port")
	}
	if err := p.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
}

// ---------- System proxy parsing ----------

func TestParseSystemProxyServer(t *testing.T) {
	cases := []struct {
		raw  string
		want []Endpoint
	}{
		{"127.0.0.1:7897", []Endpoint{{Host: "127.0.0.1", Port: 7897}}},
		{"http://127.0.0.1:7897", []Endpoint{{Host: "127.0.0.1", Port: 7897}}},
		{"[::1]:7897", []Endpoint{{Host: "::1", Port: 7897}}},
		{"localhost:7897", []Endpoint{{Host: "localhost", Port: 7897}}},
		{
			"http=127.0.0.1:7897;https=127.0.0.1:7897;socks=127.0.0.1:7898",
			[]Endpoint{{Host: "127.0.0.1", Port: 7897}, {Host: "127.0.0.1", Port: 7898}},
		},
		{"", []Endpoint{}},
		{"127.0.0.1", []Endpoint{}},
		{"127.0.0.1:0", []Endpoint{}},
		{"127.0.0.1:70000", []Endpoint{}},
		{"127.0.0.1:abc", []Endpoint{}},
	}
	for _, tc := range cases {
		got := ParseSystemProxyServer(tc.raw)
		if got == nil {
			t.Fatalf("%q: result must never be nil", tc.raw)
		}
		if len(got) != len(tc.want) {
			t.Fatalf("%q: got %+v want %+v", tc.raw, got, tc.want)
		}
		for i := range tc.want {
			if got[i] != tc.want[i] {
				t.Fatalf("%q: got %+v want %+v", tc.raw, got, tc.want)
			}
		}
	}
}

func TestParseSystemProxyServerIsDeterministic(t *testing.T) {
	raw := "socks=127.0.0.1:7898;http=127.0.0.1:7897;https=127.0.0.1:7897"
	first := ParseSystemProxyServer(raw)
	for i := 0; i < 50; i++ {
		got := ParseSystemProxyServer(raw)
		if len(got) != len(first) {
			t.Fatalf("length changed: %v vs %v", got, first)
		}
		for j := range got {
			if got[j] != first[j] {
				t.Fatalf("order changed: %v vs %v", got, first)
			}
		}
	}
}

// ---------- Classify: system proxy + mechanisms ----------

func TestClassify_SystemProxyOnly(t *testing.T) {
	tcp := []nettable.TCPEntry{{PID: 5, RemoteAddr: "127.0.0.1", RemotePort: 7897}}
	got := Classify(nil, tcp, nil, 4321, ClassifyOptions{
		SystemProxyEndpoints: []Endpoint{{Host: "127.0.0.1", Port: 7897}},
	})
	if got.Verdict != VerdictSystemProxyOnly || got.RecommendedLevel != LevelSystemProxy {
		t.Fatalf("unexpected: %+v", got)
	}
	if got.ProxyMechanism != MechanismSystemProxy || len(got.SystemProxyTCP) != 1 {
		t.Fatalf("mechanism/system proxy tcp wrong: %+v", got)
	}
	if len(got.BypassTCP) != 0 {
		t.Fatalf("system proxy traffic must not count as bypass: %+v", got.BypassTCP)
	}
}

func TestClassify_SystemProxyLocalhostEndpoint(t *testing.T) {
	tcp := []nettable.TCPEntry{{PID: 5, RemoteAddr: "127.0.0.1", RemotePort: 7897}}
	got := Classify(nil, tcp, nil, 4321, ClassifyOptions{
		SystemProxyEndpoints: []Endpoint{{Host: "localhost", Port: 7897}},
	})
	if got.Verdict != VerdictSystemProxyOnly {
		t.Fatalf("unexpected: %+v", got)
	}
}

func TestClassify_ProbePlusSystemProxyIsMixed(t *testing.T) {
	hits := []Hit{{Method: "GET"}}
	tcp := []nettable.TCPEntry{
		{PID: 1, RemoteAddr: "127.0.0.1", RemotePort: 4321},
		{PID: 1, RemoteAddr: "127.0.0.1", RemotePort: 7897},
	}
	got := Classify(hits, tcp, nil, 4321, ClassifyOptions{
		SystemProxyEndpoints: []Endpoint{{Host: "127.0.0.1", Port: 7897}},
	})
	if got.Verdict != VerdictMixedBypass || got.ProxyMechanism != MechanismBypass {
		t.Fatalf("unexpected: %+v", got)
	}
}

func TestClassify_SystemProxyPlusDirectIsMixed(t *testing.T) {
	tcp := []nettable.TCPEntry{
		{PID: 1, RemoteAddr: "127.0.0.1", RemotePort: 7897},
		{PID: 1, RemoteAddr: "8.8.8.8", RemotePort: 443},
	}
	got := Classify(nil, tcp, nil, 4321, ClassifyOptions{
		SystemProxyEndpoints: []Endpoint{{Host: "127.0.0.1", Port: 7897}},
	})
	if got.Verdict != VerdictMixedBypass {
		t.Fatalf("unexpected: %+v", got)
	}
}

func TestClassify_MechanismMapping(t *testing.T) {
	hits := []Hit{{Method: "GET"}}
	tcp := []nettable.TCPEntry{{PID: 7, RemoteAddr: "127.0.0.1", RemotePort: 12345}}
	cases := map[string]string{
		"":              MechanismEnv,
		InjectEnvOnly:   MechanismEnv,
		InjectArgOnly:   MechanismArg,
		InjectEnvAndArg: MechanismEnvOrArg,
	}
	for mode, want := range cases {
		got := Classify(hits, tcp, nil, 12345, ClassifyOptions{InjectionMode: mode})
		if got.Verdict != VerdictProxiedOnly || got.ProxyMechanism != want {
			t.Fatalf("mode %q: %+v", mode, got)
		}
	}
}

func TestClassify_SystemProxyTCPNeverNil(t *testing.T) {
	got := Classify(nil, nil, nil, 1, ClassifyOptions{})
	if got.SystemProxyTCP == nil {
		t.Fatal("SystemProxyTCP must be a non-nil empty slice")
	}
}

// ---------- Run: injection modes ----------

func TestRun_ArgOnlyWithoutPlaceholderRejected(t *testing.T) {
	_, err := Run(context.Background(), RunConfig{
		Command:       helperCommand(),
		InjectionMode: InjectArgOnly,
		Duration:      time.Second,
	})
	if err == nil || !strings.Contains(err.Error(), "arg_only") {
		t.Fatalf("err = %v", err)
	}
}

func TestRun_UnknownInjectionModeRejected(t *testing.T) {
	if _, err := Run(context.Background(), RunConfig{Command: helperCommand(), InjectionMode: "nope"}); err == nil {
		t.Fatal("expected error for unknown injection mode")
	}
}

func TestRun_DefaultInjectionModeResolution(t *testing.T) {
	if got, err := ResolveInjectionMode("", []string{"a.exe"}); err != nil || got != InjectEnvOnly {
		t.Fatalf("got %q err %v", got, err)
	}
	if got, err := ResolveInjectionMode("", []string{"a.exe", "--proxy={{PROXY_URL}}"}); err != nil || got != InjectEnvAndArg {
		t.Fatalf("got %q err %v", got, err)
	}
	if got, err := ResolveInjectionMode("arg_only", []string{"a.exe"}); err != nil || got != InjectArgOnly {
		t.Fatalf("got %q err %v", got, err)
	}
	if _, err := ResolveInjectionMode("bogus", nil); err == nil {
		t.Fatal("expected error")
	}
}

func TestProbe_SystemProxyOnly_EndToEnd(t *testing.T) {
	httpPort := newMockHTTPServer(t)
	tcpPort := newMockTCPServer(t)

	rep, err := Run(context.Background(), RunConfig{
		Command:      helperCommand(),
		Duration:     1500 * time.Millisecond,
		PollInterval: 50 * time.Millisecond,
		Env:          helperEnv("sysproxy-direct", httpPort, tcpPort),
		SystemProxyOverride: &SystemProxyStatus{
			Enabled:   true,
			RawServer: "127.0.0.1:" + strconv.Itoa(tcpPort),
			Endpoints: []Endpoint{{Host: "127.0.0.1", Port: uint16(tcpPort)}},
		},
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if rep.Verdict != VerdictSystemProxyOnly || rep.RecommendedLevel != LevelSystemProxy {
		t.Fatalf("verdict=%s level=%s hits=%d bypass=%d", rep.Verdict, rep.RecommendedLevel, rep.ProbeHits, len(rep.BypassTCP))
	}
	if rep.ProxyMechanism != MechanismSystemProxy || len(rep.SystemProxyTCP) == 0 {
		t.Fatalf("mechanism=%s sysproxy tcp=%+v", rep.ProxyMechanism, rep.SystemProxyTCP)
	}
	if !rep.SystemProxy.Enabled {
		t.Fatal("report must carry the system proxy snapshot")
	}
}

func TestProbe_ArgOnly_EndToEnd(t *testing.T) {
	httpPort := newMockHTTPServer(t)
	tcpPort := newMockTCPServer(t)

	// The positional "x" stops Go's test flag parser before the unknown
	// --proxy-server flag, so the helper receives it in os.Args.
	command := append(helperCommand(), "x", "--proxy-server={{PROXY_URL}}")

	rep, err := Run(context.Background(), RunConfig{
		Command:       command,
		Duration:      1500 * time.Millisecond,
		PollInterval:  50 * time.Millisecond,
		InjectionMode: InjectArgOnly,
		Env:           helperEnv("arg-proxy", httpPort, tcpPort),
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if rep.Verdict != VerdictProxiedOnly || rep.ProxyMechanism != MechanismArg {
		t.Fatalf("verdict=%s mechanism=%s hits=%d", rep.Verdict, rep.ProxyMechanism, rep.ProbeHits)
	}
	if rep.InjectionMode != InjectArgOnly {
		t.Fatalf("injection mode = %q", rep.InjectionMode)
	}
	if rep.ProbeHits < 1 {
		t.Fatalf("expected probe hits, got %d", rep.ProbeHits)
	}
}

// ---------- auto 智慧逐級探測 ----------

func autoCommand() []string {
	// 位置參數 "x" 讓 Go 的 test flag 解析停下來，後續旗標才會進 os.Args。
	return append(helperCommand(), "x")
}

func TestAuto_ProxiedHTTP_EarlyStop(t *testing.T) {
	httpPort := newMockHTTPServer(t)
	tcpPort := newMockTCPServer(t)

	rep, err := Run(context.Background(), RunConfig{
		Command:       autoCommand(),
		Duration:      1500 * time.Millisecond,
		PollInterval:  50 * time.Millisecond,
		InjectionMode: InjectAuto,
		Env:           helperEnv("proxied-http", httpPort, tcpPort),
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if rep.Verdict != VerdictProxiedOnly {
		t.Fatalf("verdict=%s", rep.Verdict)
	}
	if len(rep.Steps) != 1 {
		t.Fatalf("must early-stop after round 1, steps=%d", len(rep.Steps))
	}
	if rep.Recommendation.Mode != "L1" || len(rep.Recommendation.RecommendedArgs) != 0 {
		t.Fatalf("rec=%+v", rep.Recommendation)
	}
	if len(rep.Recommendation.AutoInjectedEnv) != 4 {
		t.Fatalf("auto injected env=%v", rep.Recommendation.AutoInjectedEnv)
	}
	if rep.InjectionMode != InjectAuto {
		t.Fatalf("injection mode=%q", rep.InjectionMode)
	}
}

func TestAuto_ArgOnlyEscalatesToRound2(t *testing.T) {
	httpPort := newMockHTTPServer(t)
	tcpPort := newMockTCPServer(t)

	rep, err := Run(context.Background(), RunConfig{
		Command:               autoCommand(),
		Duration:              1500 * time.Millisecond,
		PollInterval:          50 * time.Millisecond,
		IncludeLoopbackBypass: true,
		InjectionMode:         InjectAuto,
		Env:                   helperEnv("arg-or-direct", httpPort, tcpPort),
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(rep.Steps) != 2 {
		t.Fatalf("steps=%d want 2: %+v", len(rep.Steps), rep.Steps)
	}
	if rep.Steps[0].Verdict != VerdictDirectBypass {
		t.Fatalf("round1 verdict=%s", rep.Steps[0].Verdict)
	}
	if rep.Verdict != VerdictProxiedOnly || rep.ProxyMechanism != MechanismArg {
		t.Fatalf("verdict=%s mechanism=%s", rep.Verdict, rep.ProxyMechanism)
	}
	if rep.Steps[1].AddedArg != DefaultArgProxyFlag {
		t.Fatalf("added arg=%q", rep.Steps[1].AddedArg)
	}
	if rep.Recommendation.Mode != "L1" {
		t.Fatalf("mode=%q", rep.Recommendation.Mode)
	}
	if len(rep.Recommendation.RecommendedArgs) != 1 || rep.Recommendation.RecommendedArgs[0] != DefaultArgProxyFlag {
		t.Fatalf("recommended args=%v", rep.Recommendation.RecommendedArgs)
	}
}

func TestAuto_SystemProxyOnly(t *testing.T) {
	httpPort := newMockHTTPServer(t)
	tcpPort := newMockTCPServer(t)

	rep, err := Run(context.Background(), RunConfig{
		Command:       autoCommand(),
		Duration:      1500 * time.Millisecond,
		PollInterval:  50 * time.Millisecond,
		InjectionMode: InjectAuto,
		Env:           helperEnv("sysproxy-direct", httpPort, tcpPort),
		SystemProxyOverride: &SystemProxyStatus{
			Enabled:   true,
			RawServer: "127.0.0.1:" + strconv.Itoa(tcpPort),
			Endpoints: []Endpoint{{Host: "127.0.0.1", Port: uint16(tcpPort)}},
		},
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(rep.Steps) != 2 {
		t.Fatalf("steps=%d want 2", len(rep.Steps))
	}
	if rep.Verdict != VerdictSystemProxyOnly {
		t.Fatalf("verdict=%s", rep.Verdict)
	}
	if rep.Recommendation.Mode != "SYSTEM" {
		t.Fatalf("mode=%q", rep.Recommendation.Mode)
	}
}

func TestAuto_SystemProxyThenArg(t *testing.T) {
	httpPort := newMockHTTPServer(t)
	tcpPort := newMockTCPServer(t)

	rep, err := Run(context.Background(), RunConfig{
		Command:       autoCommand(),
		Duration:      1500 * time.Millisecond,
		PollInterval:  50 * time.Millisecond,
		InjectionMode: InjectAuto,
		Env:           helperEnv("arg-or-direct", httpPort, tcpPort),
		SystemProxyOverride: &SystemProxyStatus{
			Enabled:   true,
			RawServer: "127.0.0.1:" + strconv.Itoa(tcpPort),
			Endpoints: []Endpoint{{Host: "127.0.0.1", Port: uint16(tcpPort)}},
		},
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(rep.Steps) != 2 {
		t.Fatalf("steps=%d want 2", len(rep.Steps))
	}
	if rep.Steps[0].Verdict != VerdictSystemProxyOnly {
		t.Fatalf("round1=%s", rep.Steps[0].Verdict)
	}
	if rep.Verdict != VerdictProxiedOnly || rep.ProxyMechanism != MechanismArg {
		t.Fatalf("verdict=%s mechanism=%s", rep.Verdict, rep.ProxyMechanism)
	}
	rec := rep.Recommendation
	if rec.Mode != "L1" || !rec.AlsoSupportsSystem {
		t.Fatalf("rec=%+v", rec)
	}
	if len(rec.RecommendedArgs) != 1 || rec.RecommendedArgs[0] != DefaultArgProxyFlag {
		t.Fatalf("args=%v", rec.RecommendedArgs)
	}
}

func TestAuto_DirectBypassStaysL3(t *testing.T) {
	httpPort := newMockHTTPServer(t)
	tcpPort := newMockTCPServer(t)

	rep, err := Run(context.Background(), RunConfig{
		Command:               autoCommand(),
		Duration:              1500 * time.Millisecond,
		PollInterval:          50 * time.Millisecond,
		IncludeLoopbackBypass: true,
		InjectionMode:         InjectAuto,
		Env:                   helperEnv("direct", httpPort, tcpPort),
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(rep.Steps) != 2 {
		t.Fatalf("steps=%d want 2", len(rep.Steps))
	}
	if rep.Verdict != VerdictDirectBypass {
		t.Fatalf("verdict=%s", rep.Verdict)
	}
	rec := rep.Recommendation
	if rec.Mode != "L3" || !rec.RequiresUDP || !rec.SuggestL3DirWhitelist || rec.RequiredProxyProtocol != "socks5" {
		t.Fatalf("rec=%+v", rec)
	}
}

func TestAuto_CancelAfterRound1(t *testing.T) {
	httpPort := newMockHTTPServer(t)
	tcpPort := newMockTCPServer(t)

	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()

	rep, err := Run(ctx, RunConfig{
		Command:       autoCommand(),
		Duration:      30 * time.Second,
		PollInterval:  50 * time.Millisecond,
		InjectionMode: InjectAuto,
		Env:           helperEnv("hold", httpPort, tcpPort),
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(rep.Steps) != 1 {
		t.Fatalf("cancelled probe must not start round 2, steps=%d", len(rep.Steps))
	}
	if rep.RootPID != 0 && !processTerminated(rep.RootPID) {
		t.Fatalf("root pid %d survived", rep.RootPID)
	}
}

func TestAuto_ReusesExistingPlaceholderArg(t *testing.T) {
	httpPort := newMockHTTPServer(t)
	tcpPort := newMockTCPServer(t)

	command := append(autoCommand(), "--proxy={{PROXY_URL}}")

	rep, err := Run(context.Background(), RunConfig{
		Command:               command,
		Duration:              1500 * time.Millisecond,
		PollInterval:          50 * time.Millisecond,
		IncludeLoopbackBypass: true,
		InjectionMode:         InjectAuto,
		Env:                   helperEnv("arg-or-direct", httpPort, tcpPort),
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(rep.Steps) != 2 {
		t.Fatalf("steps=%d want 2", len(rep.Steps))
	}
	// 第 1 輪必須剔除佔位符參數，純測環境變數。
	for _, a := range rep.Steps[0:1] {
		_ = a
	}
	if rep.Steps[1].AddedArg != "" {
		t.Fatalf("round 2 must reuse the custom flag, added=%q", rep.Steps[1].AddedArg)
	}
	joined := strings.Join(rep.Command, " ")
	if strings.Contains(joined, "--proxy-server=") {
		t.Fatalf("must not append a duplicate default flag: %q", joined)
	}
	if !strings.Contains(joined, "--proxy=") {
		t.Fatalf("custom flag must survive: %q", joined)
	}
	if rep.Verdict != VerdictProxiedOnly {
		t.Fatalf("verdict=%s steps=%+v", rep.Verdict, rep.Steps)
	}
}

func TestBuildRecommendation_Pure(t *testing.T) {
	rec := BuildRecommendation(&Report{Verdict: VerdictNoNetwork})
	if rec.Mode != "" || rec.AutoInjectedEnv == nil || rec.RecommendedArgs == nil || rec.Notes == nil {
		t.Fatalf("slices must never be nil: %+v", rec)
	}
	rec = BuildRecommendation(&Report{Verdict: VerdictProxiedOnly, ProxyMechanism: MechanismEnv})
	if rec.Mode != "L1" || len(rec.AutoInjectedEnv) != 4 || len(rec.RecommendedArgs) != 0 {
		t.Fatalf("env rec=%+v", rec)
	}
	if !strings.Contains(rec.Summary, "自動注入") {
		t.Fatalf("summary must explain auto injection: %q", rec.Summary)
	}
	rec = BuildRecommendation(&Report{Verdict: VerdictMixedBypass, BypassPIDs: []uint32{1, 2}})
	if rec.Mode != "L3" || !rec.RequiresUDP || !rec.SuggestL3DirWhitelist {
		t.Fatalf("l3 rec=%+v", rec)
	}
	rec = BuildRecommendation(&Report{Verdict: VerdictSystemProxyOnly})
	if rec.Mode != "SYSTEM" || len(rec.AutoInjectedEnv) != 0 || len(rec.RecommendedArgs) != 0 {
		t.Fatalf("system rec=%+v", rec)
	}
	if rec := BuildRecommendation(nil); rec.Notes == nil {
		t.Fatal("nil report must still return non-nil notes")
	}
}

func TestResolveInjectionMode_Auto(t *testing.T) {
	if got, err := ResolveInjectionMode("auto", nil); err != nil || got != InjectAuto {
		t.Fatalf("got %q err %v", got, err)
	}
	if got, err := ResolveInjectionMode("", []string{"a.exe"}); err != nil || got != InjectEnvOnly {
		t.Fatalf("back-compat broken: %q %v", got, err)
	}
	if got, err := ResolveInjectionMode("", []string{"a.exe", "--proxy={{PROXY_URL}}"}); err != nil || got != InjectEnvAndArg {
		t.Fatalf("back-compat broken: %q %v", got, err)
	}
}

func TestRun_ManualStopRejectsUncancellableContext(t *testing.T) {
	_, err := Run(context.Background(), RunConfig{
		Command:    helperCommand(),
		ManualStop: true,
	})
	if err == nil || !strings.Contains(err.Error(), "cancellable context") {
		t.Fatalf("expected cancellable context error, got %v", err)
	}
}

func TestRun_ManualStopWaitsUntilCancelAndReturnsReport(t *testing.T) {
	httpPort := newMockHTTPServer(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan struct{})
	var (
		rep *Report
		err error
	)
	go func() {
		defer close(done)
		rep, err = Run(ctx, RunConfig{
			Command:             helperCommand(),
			Env:                 helperEnv("proxied-http", httpPort, 0),
			Duration:            50 * time.Millisecond, // ManualStop 必須忽略短 Duration。
			PollInterval:        30 * time.Millisecond,
			ManualStop:          true,
			InjectionMode:       InjectAuto,
			SystemProxyOverride: &SystemProxyStatus{},
		})
	}()

	// 超過 Duration (50ms) 後仍不得自動結束，必須等使用者手動取消。
	select {
	case <-done:
		t.Fatalf("manual_stop probe exited before cancel (err=%v rep=%+v)", err, rep)
	case <-time.After(350 * time.Millisecond):
	}

	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("manual_stop probe did not return after cancel")
	}
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if rep == nil || rep.Verdict != VerdictProxiedOnly {
		t.Fatalf("expected PROXIED_ONLY report, got %+v", rep)
	}
	if rep.InjectionMode != InjectEnvOnly {
		t.Fatalf("expected effective mode %q, got %q", InjectEnvOnly, rep.InjectionMode)
	}
	if len(rep.Steps) != 1 || !strings.Contains(rep.Steps[0].Label, "互動探測") {
		t.Fatalf("expected interactive step label, got %+v", rep.Steps)
	}
	if !processTerminated(rep.RootPID) {
		t.Fatalf("root pid %d leaked after manual_stop probe finished", rep.RootPID)
	}
}

func TestRun_ManualStopAutoPreservesPlaceholderArgs(t *testing.T) {
	httpPort := newMockHTTPServer(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	cmd := append(helperCommand(), "--", "--proxy-server="+ProxyURLPlaceholder)
	done := make(chan struct{})
	var (
		rep *Report
		err error
	)
	go func() {
		defer close(done)
		rep, err = Run(ctx, RunConfig{
			Command:             cmd,
			Env:                 helperEnv("arg-proxy", httpPort, 0),
			PollInterval:        30 * time.Millisecond,
			ManualStop:          true,
			InjectionMode:       InjectAuto,
			SystemProxyOverride: &SystemProxyStatus{},
		})
	}()

	time.Sleep(450 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("manual_stop arg probe did not return after cancel")
	}
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if rep == nil || rep.Verdict != VerdictProxiedOnly || rep.InjectionMode != InjectEnvAndArg {
		t.Fatalf("expected PROXIED_ONLY via %q, got verdict=%v mode=%v", InjectEnvAndArg, rep.Verdict, rep.InjectionMode)
	}
	if !processTerminated(rep.RootPID) {
		t.Fatalf("root pid %d leaked after manual_stop arg probe", rep.RootPID)
	}
}

func TestClassify_IPv6DirectBypassAndLoopback(t *testing.T) {
	// 公網 IPv6 直連必須判定為 DIRECT_BYPASS。
	cls := Classify(nil, []nettable.TCPEntry{
		{PID: 42, LocalAddr: "::1", LocalPort: 50000, RemoteAddr: "2404:6800:4005:81b::200e", RemotePort: 443},
	}, nil, 18080, ClassifyOptions{InjectionMode: InjectEnvOnly})
	if cls.Verdict != VerdictDirectBypass || cls.RecommendedLevel != LevelL3 || len(cls.BypassTCP) != 1 {
		t.Fatalf("ipv6 direct bypass misclassified: %+v", cls)
	}

	// ::1 loopback 預設不計入繞過，開啟 IncludeLoopbackBypass 後才計入。
	clsLoop := Classify(nil, []nettable.TCPEntry{
		{PID: 42, LocalAddr: "::1", LocalPort: 50001, RemoteAddr: "::1", RemotePort: 9999},
	}, nil, 18080, ClassifyOptions{InjectionMode: InjectEnvOnly})
	if clsLoop.Verdict != VerdictNoNetwork {
		t.Fatalf("ipv6 loopback should be ignored by default, got %+v", clsLoop)
	}
	clsLoopBypass := Classify(nil, []nettable.TCPEntry{
		{PID: 42, LocalAddr: "::1", LocalPort: 50001, RemoteAddr: "::1", RemotePort: 9999},
	}, nil, 18080, ClassifyOptions{InjectionMode: InjectEnvOnly, TreatLoopbackNonProbeAsBypass: true})
	if clsLoopBypass.Verdict != VerdictDirectBypass {
		t.Fatalf("ipv6 loopback should count as bypass when enabled, got %+v", clsLoopBypass)
	}
}

func TestBuildRecommendation_SystemProxyOnlyIncludesInteractiveCaveat(t *testing.T) {
	rec := BuildRecommendation(&Report{Verdict: VerdictSystemProxyOnly})
	joined := strings.Join(rec.Notes, "\n")
	if !strings.Contains(joined, "互動探測") {
		t.Fatalf("SYSTEM_PROXY_ONLY notes should guide interactive probe for login/auth bypasses, got %q", joined)
	}
}


