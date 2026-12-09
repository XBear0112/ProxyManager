// Package socksprobe 提供免管理員權限的上游 SOCKS5 自檢（RFC 1928 / RFC 1929）。
//
// Probe 僅使用標準庫完成 TCP 握手、選用帳密驗證與 UDP ASSOCIATE 可用性探測，
// 供 M2 GUI 與 L3 前置檢查共用同一份診斷結果。
package socksprobe

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"
)

// DefaultTimeout 是 Config.Timeout 為 0 時採用的逾時值。
const DefaultTimeout = 3 * time.Second

// MaxCredentialLen 是 RFC 1929 帳密欄位的位元組上限。
const MaxCredentialLen = 255

const (
	versionSOCKS5        = 0x05
	methodNoAuth         = 0x00
	methodUserPass       = 0x02
	methodNoneAcceptable = 0xFF
	versionUserPass      = 0x01
	cmdUDPAssociate      = 0x03

	atypIPv4   = 0x01
	atypDomain = 0x03
	atypIPv6   = 0x04
)

// Config 描述一次上游 SOCKS5 自檢的目標。
type Config struct {
	Host     string
	Port     int
	Username string
	Password string
	Timeout  time.Duration
}

// Result 是自檢結果，附 JSON tag 供 M2 Wails GUI 直接序列化。
type Result struct {
	TCPOK        bool   `json:"tcp_ok"`
	AuthMethod   string `json:"auth_method"`
	UDPASSOCIATE bool   `json:"udp_associate"`
	RelayAddr    string `json:"relay_addr"`
	ReplyCode    byte   `json:"reply_code"`
	LatencyMs    int64  `json:"latency_ms"`
	Detail       string `json:"detail"`
}

func (c Config) normalized() (Config, error) {
	host := strings.TrimSpace(c.Host)
	if host == "" {
		return c, errors.New("socksprobe: host is required")
	}
	if c.Port < 1 || c.Port > 65535 {
		return c, fmt.Errorf("socksprobe: port %d out of range 1..65535", c.Port)
	}
	if c.Timeout < 0 {
		return c, fmt.Errorf("socksprobe: negative timeout %s", c.Timeout)
	}
	if len(c.Username) > MaxCredentialLen || len(c.Password) > MaxCredentialLen {
		return c, fmt.Errorf("socksprobe: username/password exceeds %d bytes", MaxCredentialLen)
	}
	c.Host = host
	if c.Timeout == 0 {
		c.Timeout = DefaultTimeout
	}
	return c, nil
}

// Probe 對上游 SOCKS5 執行 TCP 握手與 UDP ASSOCIATE 自檢。
//
// 契約：非法 cfg 回傳 (nil, err)；合法 cfg 下的任何網路／協定失敗皆回傳
// 非 nil 的 *Result 與 nil error，讓上層能一致展示診斷資訊。
func Probe(ctx context.Context, cfg Config) (*Result, error) {
	c, err := cfg.normalized()
	if err != nil {
		return nil, err
	}
	if ctx == nil {
		ctx = context.Background()
	}

	res := &Result{}
	start := time.Now()
	done := func() *Result {
		res.LatencyMs = time.Since(start).Milliseconds()
		return res
	}

	addr := net.JoinHostPort(c.Host, strconv.Itoa(c.Port))
	dialer := &net.Dialer{Timeout: c.Timeout}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		res.Detail = "tcp connect failed: " + sanitizeErr(ctx, err)
		return done(), nil
	}
	defer conn.Close()

	deadline := time.Now().Add(c.Timeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = conn.SetDeadline(deadline)

	// ctx 取消時主動中斷阻塞中的讀寫，避免自檢卡死。
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		select {
		case <-ctx.Done():
			_ = conn.Close()
		case <-stop:
		}
	}()

	offerUserPass := c.Username != "" || c.Password != ""
	greeting := []byte{versionSOCKS5, 0x01, methodNoAuth}
	if offerUserPass {
		greeting = []byte{versionSOCKS5, 0x02, methodNoAuth, methodUserPass}
	}
	if _, err := conn.Write(greeting); err != nil {
		res.Detail = "greeting write failed: " + sanitizeErr(ctx, err)
		return done(), nil
	}

	reply := make([]byte, 2)
	if _, err := io.ReadFull(conn, reply); err != nil {
		res.Detail = "greeting reply truncated: " + sanitizeErr(ctx, err)
		return done(), nil
	}
	if reply[0] != versionSOCKS5 {
		res.Detail = fmt.Sprintf("not a SOCKS5 server: greeting version 0x%02x", reply[0])
		return done(), nil
	}

	switch reply[1] {
	case methodNoAuth:
		res.AuthMethod = "none"
	case methodUserPass:
		if !offerUserPass {
			res.Detail = "server requires username/password authentication but no credentials supplied"
			return done(), nil
		}
		if err := negotiateUserPass(conn, c.Username, c.Password); err != nil {
			res.Detail = err.Error()
			return done(), nil
		}
		res.AuthMethod = "userpass"
	case methodNoneAcceptable:
		res.Detail = "no acceptable authentication method (0xFF)"
		return done(), nil
	default:
		res.Detail = fmt.Sprintf("unsupported authentication method 0x%02x", reply[1])
		return done(), nil
	}

	res.TCPOK = true

	req := []byte{versionSOCKS5, cmdUDPAssociate, 0x00, atypIPv4, 0, 0, 0, 0, 0, 0}
	if _, err := conn.Write(req); err != nil {
		res.Detail = "udp associate request write failed: " + sanitizeErr(ctx, err)
		return done(), nil
	}

	hdr := make([]byte, 4)
	if _, err := io.ReadFull(conn, hdr); err != nil {
		res.Detail = "udp associate reply truncated: " + sanitizeErr(ctx, err)
		return done(), nil
	}
	if hdr[0] != versionSOCKS5 {
		res.Detail = fmt.Sprintf("udp associate reply has invalid version 0x%02x", hdr[0])
		return done(), nil
	}
	res.ReplyCode = hdr[1]

	// 先回報真實拒絕碼：REP != 0 時不少伺服器不會送出完整 BND.ADDR，
	// 若先解析位址會把真正的拒絕原因覆寫成 malformed。
	if res.ReplyCode != 0x00 {
		res.Detail = fmt.Sprintf("udp associate rejected: %s (0x%02x)", replyText(res.ReplyCode), res.ReplyCode)
		return done(), nil
	}

	host, port, err := readBoundAddr(conn, hdr[3])
	if err != nil {
		res.Detail = "udp associate reply malformed: " + err.Error()
		return done(), nil
	}
	if port == 0 {
		res.Detail = "udp associate returned unusable relay port 0"
		return done(), nil
	}
	res.UDPASSOCIATE = true
	res.RelayAddr = net.JoinHostPort(host, strconv.Itoa(port))
	res.Detail = "ok"
	return done(), nil
}

func negotiateUserPass(conn net.Conn, user, pass string) error {
	buf := make([]byte, 0, 3+len(user)+len(pass))
	buf = append(buf, versionUserPass, byte(len(user)))
	buf = append(buf, user...)
	buf = append(buf, byte(len(pass)))
	buf = append(buf, pass...)
	if _, err := conn.Write(buf); err != nil {
		return fmt.Errorf("auth request write failed: %w", err)
	}
	reply := make([]byte, 2)
	if _, err := io.ReadFull(conn, reply); err != nil {
		return fmt.Errorf("auth reply truncated: %w", err)
	}
	if reply[0] != versionUserPass {
		return fmt.Errorf("auth reply has invalid version 0x%02x", reply[0])
	}
	if reply[1] != 0x00 {
		// 嚴禁在此回傳密碼原文。
		return fmt.Errorf("username/password authentication rejected (status 0x%02x)", reply[1])
	}
	return nil
}

func readBoundAddr(r io.Reader, atyp byte) (string, int, error) {
	switch atyp {
	case atypIPv4:
		buf := make([]byte, 4+2)
		if _, err := io.ReadFull(r, buf); err != nil {
			return "", 0, fmt.Errorf("ipv4 bound address truncated: %w", err)
		}
		return net.IP(buf[:4]).String(), int(binary.BigEndian.Uint16(buf[4:])), nil
	case atypDomain:
		var n [1]byte
		if _, err := io.ReadFull(r, n[:]); err != nil {
			return "", 0, fmt.Errorf("domain length truncated: %w", err)
		}
		if n[0] == 0 {
			return "", 0, errors.New("empty domain name in bound address")
		}
		buf := make([]byte, int(n[0])+2)
		if _, err := io.ReadFull(r, buf); err != nil {
			return "", 0, fmt.Errorf("domain bound address truncated: %w", err)
		}
		return string(buf[:n[0]]), int(binary.BigEndian.Uint16(buf[n[0]:])), nil
	case atypIPv6:
		buf := make([]byte, 16+2)
		if _, err := io.ReadFull(r, buf); err != nil {
			return "", 0, fmt.Errorf("ipv6 bound address truncated: %w", err)
		}
		return net.IP(buf[:16]).String(), int(binary.BigEndian.Uint16(buf[16:])), nil
	default:
		return "", 0, fmt.Errorf("unsupported address type 0x%02x", atyp)
	}
}

func sanitizeErr(ctx context.Context, err error) string {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err().Error()
	}
	return err.Error()
}

func replyText(code byte) string {
	switch code {
	case 0x00:
		return "succeeded"
	case 0x01:
		return "general SOCKS server failure"
	case 0x02:
		return "connection not allowed by ruleset"
	case 0x03:
		return "network unreachable"
	case 0x04:
		return "host unreachable"
	case 0x05:
		return "connection refused"
	case 0x06:
		return "TTL expired"
	case 0x07:
		return "command not supported"
	case 0x08:
		return "address type not supported"
	default:
		return "unknown reply code"
	}
}
