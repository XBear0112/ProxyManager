package socksprobe

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"
)

type mockOpts struct {
	raw        []byte // 直接寫出後返回（模擬非 SOCKS5 伺服器）
	silent     bool   // 讀完 greeting 後不回應
	method     byte
	authStatus byte
	udpReply   []byte
	udpSilent  bool
}

func startMock(t *testing.T, o mockOpts) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				handle(c, o)
			}()
		}
	}()
	return ln.Addr().String()
}

func handle(c net.Conn, o mockOpts) {
	if o.raw != nil {
		_, _ = c.Write(o.raw)
		return
	}
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(c, hdr); err != nil {
		return
	}
	methods := make([]byte, int(hdr[1]))
	if _, err := io.ReadFull(c, methods); err != nil {
		return
	}
	if o.silent {
		var b [1]byte
		_, _ = c.Read(b[:])
		return
	}
	_, _ = c.Write([]byte{0x05, o.method})
	if o.method == methodUserPass {
		sub := make([]byte, 2)
		if _, err := io.ReadFull(c, sub); err != nil {
			return
		}
		user := make([]byte, int(sub[1]))
		if _, err := io.ReadFull(c, user); err != nil {
			return
		}
		var pl [1]byte
		if _, err := io.ReadFull(c, pl[:]); err != nil {
			return
		}
		pass := make([]byte, int(pl[0]))
		if _, err := io.ReadFull(c, pass); err != nil {
			return
		}
		_, _ = c.Write([]byte{0x01, o.authStatus})
		if o.authStatus != 0x00 {
			return
		}
	}
	req := make([]byte, 10)
	if _, err := io.ReadFull(c, req); err != nil {
		return
	}
	if o.udpSilent {
		var b [1]byte
		_, _ = c.Read(b[:])
		return
	}
	_, _ = c.Write(o.udpReply)
}

func split(t *testing.T, addr string) (string, int) {
	t.Helper()
	h, p, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatalf("split %q: %v", addr, err)
	}
	port, err := strconv.Atoi(p)
	if err != nil {
		t.Fatalf("atoi %q: %v", p, err)
	}
	return h, port
}

func udpIPv4(rep byte, ip string, port int) []byte {
	b := []byte{0x05, rep, 0x00, atypIPv4}
	b = append(b, net.ParseIP(ip).To4()...)
	var pb [2]byte
	binary.BigEndian.PutUint16(pb[:], uint16(port))
	return append(b, pb[:]...)
}

func udpDomain(rep byte, name string, port int) []byte {
	b := []byte{0x05, rep, 0x00, atypDomain, byte(len(name))}
	b = append(b, name...)
	var pb [2]byte
	binary.BigEndian.PutUint16(pb[:], uint16(port))
	return append(b, pb[:]...)
}

func udpIPv6(rep byte, ip string, port int) []byte {
	b := []byte{0x05, rep, 0x00, atypIPv6}
	b = append(b, net.ParseIP(ip).To16()...)
	var pb [2]byte
	binary.BigEndian.PutUint16(pb[:], uint16(port))
	return append(b, pb[:]...)
}

func TestProbe_InvalidConfig(t *testing.T) {
	cases := []struct {
		name string
		cfg  Config
	}{
		{"empty host", Config{Host: "  ", Port: 1080}},
		{"port zero", Config{Host: "127.0.0.1", Port: 0}},
		{"port too big", Config{Host: "127.0.0.1", Port: 65536}},
		{"negative timeout", Config{Host: "127.0.0.1", Port: 1080, Timeout: -time.Second}},
		{"long username", Config{Host: "127.0.0.1", Port: 1080, Username: strings.Repeat("u", 256)}},
		{"long password", Config{Host: "127.0.0.1", Port: 1080, Password: strings.Repeat("p", 256)}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res, err := Probe(context.Background(), tc.cfg)
			if err == nil {
				t.Fatalf("expected error, got result %+v", res)
			}
			if res != nil {
				t.Fatalf("expected nil result, got %+v", res)
			}
		})
	}
}

func TestProbe_NoAuthSuccess(t *testing.T) {
	cases := []struct {
		name      string
		reply     []byte
		wantRelay string
	}{
		{"ipv4", udpIPv4(0x00, "127.0.0.1", 1080), "127.0.0.1:1080"},
		{"domain", udpDomain(0x00, "relay.example.com", 1081), "relay.example.com:1081"},
		{"ipv6", udpIPv6(0x00, "::1", 1082), "[::1]:1082"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			host, port := split(t, startMock(t, mockOpts{method: methodNoAuth, udpReply: tc.reply}))
			res, err := Probe(context.Background(), Config{Host: host, Port: port})
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if !res.TCPOK || !res.UDPASSOCIATE {
				t.Fatalf("expected full success, got %+v", res)
			}
			if res.AuthMethod != "none" {
				t.Fatalf("auth method = %q", res.AuthMethod)
			}
			if res.RelayAddr != tc.wantRelay {
				t.Fatalf("relay = %q, want %q", res.RelayAddr, tc.wantRelay)
			}
			if res.ReplyCode != 0x00 {
				t.Fatalf("reply code = 0x%02x", res.ReplyCode)
			}
		})
	}
}

func TestProbe_UserPassSuccess(t *testing.T) {
	host, port := split(t, startMock(t, mockOpts{
		method:     methodUserPass,
		authStatus: 0x00,
		udpReply:   udpIPv4(0x00, "127.0.0.1", 9050),
	}))
	res, err := Probe(context.Background(), Config{Host: host, Port: port, Username: "alice", Password: "s3cret"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !res.TCPOK || !res.UDPASSOCIATE || res.AuthMethod != "userpass" {
		t.Fatalf("unexpected result %+v", res)
	}
}

func TestProbe_UserPassRejected(t *testing.T) {
	const password = "sup3r-s3cret"
	host, port := split(t, startMock(t, mockOpts{method: methodUserPass, authStatus: 0x01}))
	res, err := Probe(context.Background(), Config{Host: host, Port: port, Username: "alice", Password: password})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.TCPOK {
		t.Fatalf("expected TCPOK=false, got %+v", res)
	}
	if strings.Contains(res.Detail, password) {
		t.Fatalf("detail leaked password: %q", res.Detail)
	}
}

func TestProbe_AuthNotOffered(t *testing.T) {
	t.Run("requires userpass", func(t *testing.T) {
		host, port := split(t, startMock(t, mockOpts{method: methodUserPass, authStatus: 0x00, udpReply: udpIPv4(0x00, "127.0.0.1", 1080)}))
		res, err := Probe(context.Background(), Config{Host: host, Port: port})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if res.TCPOK {
			t.Fatalf("expected TCPOK=false, got %+v", res)
		}
	})
	t.Run("no acceptable", func(t *testing.T) {
		host, port := split(t, startMock(t, mockOpts{method: methodNoneAcceptable}))
		res, err := Probe(context.Background(), Config{Host: host, Port: port})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if res.TCPOK || res.AuthMethod != "" {
			t.Fatalf("unexpected result %+v", res)
		}
	})
}

func TestProbe_UDPAssociateFailures(t *testing.T) {
	cases := []struct {
		name  string
		reply []byte
	}{
		{"command not supported", udpIPv4(0x07, "0.0.0.0", 0)},
		{"zero relay port", udpIPv4(0x00, "127.0.0.1", 0)},
		{"truncated header", []byte{0x05, 0x00, 0x00}},
		{"truncated addr", []byte{0x05, 0x00, 0x00, atypIPv4, 0x7f, 0x00}},
		{"unknown atyp", []byte{0x05, 0x00, 0x00, 0x09, 0x00}},
		{"empty domain", []byte{0x05, 0x00, 0x00, atypDomain, 0x00, 0x00, 0x00}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			host, port := split(t, startMock(t, mockOpts{method: methodNoAuth, udpReply: tc.reply}))
			res, err := Probe(context.Background(), Config{Host: host, Port: port})
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if !res.TCPOK {
				t.Fatalf("expected TCPOK=true, got %+v", res)
			}
			if res.UDPASSOCIATE || res.RelayAddr != "" {
				t.Fatalf("expected no relay, got %+v", res)
			}
			if res.Detail == "" {
				t.Fatalf("expected diagnostic detail")
			}
		})
	}
	t.Run("command not supported text", func(t *testing.T) {
		host, port := split(t, startMock(t, mockOpts{method: methodNoAuth, udpReply: udpIPv4(0x07, "0.0.0.0", 0)}))
		res, _ := Probe(context.Background(), Config{Host: host, Port: port})
		if !strings.Contains(res.Detail, "command not supported") {
			t.Fatalf("detail = %q", res.Detail)
		}
		if res.ReplyCode != 0x07 {
			t.Fatalf("reply code = 0x%02x", res.ReplyCode)
		}
	})
}

func TestProbe_RejectReplyWithoutBoundAddr(t *testing.T) {
	// REP != 0x00 時伺服器可能只送 4-byte 標頭；真實拒絕碼不得被 malformed 覆寫。
	for _, reply := range [][]byte{
		{0x05, 0x07, 0x00, 0x00},
		{0x05, 0x07, 0x00, atypIPv4},
	} {
		host, port := split(t, startMock(t, mockOpts{method: methodNoAuth, udpReply: reply}))
		res, err := Probe(context.Background(), Config{Host: host, Port: port})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !res.TCPOK || res.UDPASSOCIATE {
			t.Fatalf("unexpected result %+v", res)
		}
		if res.ReplyCode != 0x07 {
			t.Fatalf("reply code = 0x%02x, want 0x07", res.ReplyCode)
		}
		if !strings.Contains(res.Detail, "command not supported") {
			t.Fatalf("reject reason masked: %q", res.Detail)
		}
		if strings.Contains(res.Detail, "malformed") {
			t.Fatalf("reject reason masked by malformed reply: %q", res.Detail)
		}
	}
}

func TestProbe_NotSOCKS5(t *testing.T) {
	host, port := split(t, startMock(t, mockOpts{raw: []byte("HTTP/1.1 200 OK\r\n\r\n")}))
	res, err := Probe(context.Background(), Config{Host: host, Port: port})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.TCPOK || res.UDPASSOCIATE {
		t.Fatalf("unexpected result %+v", res)
	}
}

func TestProbe_ConnectionRefused(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	host, port := split(t, addr)
	res, err := Probe(context.Background(), Config{Host: host, Port: port})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.TCPOK || res.Detail == "" {
		t.Fatalf("unexpected result %+v", res)
	}
}

func TestProbe_TimeoutAndCancel(t *testing.T) {
	t.Run("timeout", func(t *testing.T) {
		host, port := split(t, startMock(t, mockOpts{silent: true}))
		start := time.Now()
		res, err := Probe(context.Background(), Config{Host: host, Port: port, Timeout: 150 * time.Millisecond})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if res.TCPOK {
			t.Fatalf("expected TCPOK=false, got %+v", res)
		}
		if elapsed := time.Since(start); elapsed > 3*time.Second {
			t.Fatalf("probe did not converge quickly: %s", elapsed)
		}
	})
	t.Run("ctx cancel", func(t *testing.T) {
		host, port := split(t, startMock(t, mockOpts{silent: true}))
		ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
		defer cancel()
		start := time.Now()
		res, err := Probe(ctx, Config{Host: host, Port: port, Timeout: 5 * time.Second})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if res.TCPOK {
			t.Fatalf("expected TCPOK=false, got %+v", res)
		}
		if elapsed := time.Since(start); elapsed > 3*time.Second {
			t.Fatalf("probe did not converge quickly: %s", elapsed)
		}
	})
}
