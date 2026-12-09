package probe

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Hit records one request that went through the probe proxy.
type Hit struct {
	Method     string  `json:"method"`
	TargetHost string  `json:"target_host"`
	TargetPort int     `json:"target_port"`
	ClientPort int     `json:"client_port"`
	Timestamp  float64 `json:"timestamp"`
}

// ProxyServer is a minimal local HTTP / CONNECT proxy used as the L1 probe
// sink. It only ever binds to loopback.
type ProxyServer struct {
	ln net.Listener

	mu     sync.Mutex
	hits   []Hit
	conns  map[net.Conn]struct{}
	closed bool

	wg sync.WaitGroup
}

// isLoopbackHost reports whether host is "localhost" or a loopback IP literal
// (127.0.0.0/8, ::1). Everything else — including the empty host, 0.0.0.0 and
// :: — is rejected, so the probe sink can never be reachable off-box.
func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	return ip.IsLoopback()
}

// NewProxyServer binds addr (default "127.0.0.1:0") and starts accepting.
// It refuses any address whose host is not loopback: the documented invariant
// "only ever binds to loopback" is enforced here rather than merely asserted.
func NewProxyServer(addr string) (*ProxyServer, error) {
	if addr == "" {
		addr = "127.0.0.1:0"
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("probe: invalid proxy address %q: %w", addr, err)
	}
	if !isLoopbackHost(host) {
		return nil, fmt.Errorf("probe: refusing to bind non-loopback address %q", addr)
	}
	ln, err := net.Listen("tcp", net.JoinHostPort(host, port))
	if err != nil {
		return nil, err
	}
	p := &ProxyServer{ln: ln, conns: make(map[net.Conn]struct{})}
	p.wg.Add(1)
	go p.acceptLoop()
	return p, nil
}

// Port returns the bound TCP port.
func (p *ProxyServer) Port() uint16 {
	if tcp, ok := p.ln.Addr().(*net.TCPAddr); ok {
		return uint16(tcp.Port)
	}
	return 0
}

// Addr returns the bound listen address.
func (p *ProxyServer) Addr() string { return p.ln.Addr().String() }

// Hits returns a copy of all recorded hits.
func (p *ProxyServer) Hits() []Hit {
	p.mu.Lock()
	defer p.mu.Unlock()
	res := make([]Hit, len(p.hits))
	copy(res, p.hits)
	return res
}

// Close is idempotent: it closes the listener plus every live connection and
// waits for all worker goroutines to converge.
func (p *ProxyServer) Close() error {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil
	}
	p.closed = true
	live := make([]net.Conn, 0, len(p.conns))
	for c := range p.conns {
		live = append(live, c)
	}
	p.mu.Unlock()

	err := p.ln.Close()
	for _, c := range live {
		_ = c.Close()
	}
	p.wg.Wait()
	return err
}

// track registers a live connection. It returns false when the server is
// already closing, in which case the caller must close the connection itself:
// Close() may already have snapshotted p.conns, so tracking after that point
// would leak the connection and block p.wg.Wait() forever.
func (p *ProxyServer) track(c net.Conn) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return false
	}
	p.conns[c] = struct{}{}
	return true
}

func (p *ProxyServer) untrack(c net.Conn) {
	p.mu.Lock()
	delete(p.conns, c)
	p.mu.Unlock()
}

func (p *ProxyServer) acceptLoop() {
	defer p.wg.Done()
	for {
		conn, err := p.ln.Accept()
		if err != nil {
			p.mu.Lock()
			closed := p.closed
			p.mu.Unlock()
			if closed {
				return
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			return
		}
		if !p.track(conn) {
			_ = conn.Close()
			return
		}
		p.wg.Add(1)
		go func() {
			defer p.wg.Done()
			p.handle(conn)
		}()
	}
}

func (p *ProxyServer) record(method, host string, port int, conn net.Conn) {
	clientPort := 0
	if tcp, ok := conn.RemoteAddr().(*net.TCPAddr); ok {
		clientPort = tcp.Port
	}
	h := Hit{
		Method:     method,
		TargetHost: host,
		TargetPort: port,
		ClientPort: clientPort,
		Timestamp:  float64(time.Now().UnixNano()) / 1e9,
	}
	p.mu.Lock()
	p.hits = append(p.hits, h)
	p.mu.Unlock()
}

func writeStatus(conn net.Conn, status string) {
	_, _ = io.WriteString(conn, "HTTP/1.1 "+status+"\r\n\r\n")
}

func readHead(conn net.Conn) (string, []byte, error) {
	var buf []byte
	tmp := make([]byte, 4096)
	for {
		n, err := conn.Read(tmp)
		if n > 0 {
			buf = append(buf, tmp[:n]...)
			if i := bytes.Index(buf, []byte("\r\n\r\n")); i >= 0 {
				return string(buf[:i]), buf[i+4:], nil
			}
			if len(buf) > 65536 {
				return "", nil, errors.New("probe: request head too large")
			}
		}
		if err != nil {
			return "", nil, err
		}
	}
}

// dialUpstream connects to the target and registers the connection. It returns
// nil when the server is already closing.
func (p *ProxyServer) dialUpstream(host string, port int) net.Conn {
	upstream, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(port)), 5*time.Second)
	if err != nil {
		return nil
	}
	if !p.track(upstream) {
		_ = upstream.Close()
		return nil
	}
	return upstream
}

func validPort(port int) bool { return port >= 1 && port <= 65535 }

func (p *ProxyServer) handle(conn net.Conn) {
	defer p.untrack(conn)
	defer conn.Close()

	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	head, rest, err := readHead(conn)
	if err != nil {
		return
	}
	lines := strings.Split(head, "\r\n")
	parts := strings.SplitN(lines[0], " ", 3)
	if len(parts) != 3 {
		writeStatus(conn, "400 Bad Request")
		return
	}
	rawMethod, target := parts[0], parts[1]
	method := strings.ToUpper(rawMethod)

	if method == "CONNECT" {
		// net.SplitHostPort understands "[::1]:8080" and rejects a bare
		// "[::1]" without a port.
		host, portStr, err := net.SplitHostPort(target)
		if err != nil {
			writeStatus(conn, "400 Bad Request")
			return
		}
		port, err := strconv.Atoi(portStr)
		if err != nil || strings.TrimSpace(host) == "" || !validPort(port) {
			writeStatus(conn, "400 Bad Request")
			return
		}
		p.record(method, host, port, conn)
		upstream := p.dialUpstream(host, port)
		if upstream == nil {
			writeStatus(conn, "502 Bad Gateway")
			return
		}
		defer p.untrack(upstream)
		defer upstream.Close()
		writeStatus(conn, "200 Connection Established")
		relay(conn, upstream, nil, rest)
		return
	}

	u, err := url.Parse(target)
	if err != nil || u.Scheme == "" || u.Hostname() == "" {
		writeStatus(conn, "400 Bad Request")
		return
	}
	var port int
	switch strings.ToLower(u.Scheme) {
	case "http":
		port = 80
	case "https":
		port = 443
	default:
		writeStatus(conn, "400 Bad Request")
		return
	}
	if ps := u.Port(); ps != "" {
		port, err = strconv.Atoi(ps)
		if err != nil || !validPort(port) {
			writeStatus(conn, "400 Bad Request")
			return
		}
	}
	host := u.Hostname()
	path := u.RequestURI()
	if path == "" {
		path = "/"
	}

	p.record(method, host, port, conn)
	upstream := p.dialUpstream(host, port)
	if upstream == nil {
		writeStatus(conn, "502 Bad Gateway")
		return
	}
	defer p.untrack(upstream)
	defer upstream.Close()

	var b strings.Builder
	fmt.Fprintf(&b, "%s %s HTTP/1.1\r\n", rawMethod, path)
	for _, line := range lines[1:] {
		if strings.HasPrefix(strings.ToLower(line), "proxy-connection") {
			continue
		}
		b.WriteString(line)
		b.WriteString("\r\n")
	}
	b.WriteString("\r\n")
	relay(conn, upstream, []byte(b.String()), rest)
}

func relay(client, upstream net.Conn, head, leftover []byte) {
	if len(head) > 0 {
		if _, err := upstream.Write(head); err != nil {
			return
		}
	}
	_ = client.SetReadDeadline(time.Time{})
	_ = upstream.SetReadDeadline(time.Time{})

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		pump(client, upstream, leftover)
	}()
	go func() {
		defer wg.Done()
		pump(upstream, client, nil)
	}()
	wg.Wait()
}

func pump(src, dst net.Conn, initial []byte) {
	defer func() {
		if tcp, ok := dst.(*net.TCPConn); ok {
			_ = tcp.CloseWrite()
		}
	}()
	if len(initial) > 0 {
		if _, err := dst.Write(initial); err != nil {
			return
		}
	}
	_, _ = io.Copy(dst, src)
}
