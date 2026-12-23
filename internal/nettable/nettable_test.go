//go:build windows

package nettable

import (
	"errors"
	"io"
	"net"
	"os"
	"testing"
	"time"
)

type fakePIDs struct {
	pids   []uint32
	images map[uint32]string
}

func (f *fakePIDs) ListPIDs() ([]uint32, error) { return f.pids, nil }

func (f *fakePIDs) QueryProcessImageName(pid uint32) (string, error) {
	return f.images[pid], nil
}

type fakeReader struct {
	tcp []TCPEntry
	udp []UDPEntry
}

func (f *fakeReader) ReadTCP() ([]TCPEntry, error) { return f.tcp, nil }
func (f *fakeReader) ReadUDP() ([]UDPEntry, error) { return f.udp, nil }

func TestPollOnce_FiltersAndDeduplicates(t *testing.T) {
	pids := &fakePIDs{pids: []uint32{100, 200}, images: map[uint32]string{100: `C:\a.exe`, 200: `C:\b.exe`}}
	reader := &fakeReader{
		tcp: []TCPEntry{
			{PID: 100, State: 5, LocalAddr: "127.0.0.1", LocalPort: 5000, RemoteAddr: "1.2.3.4", RemotePort: 443},
			{PID: 100, State: MIB_TCP_STATE_LISTEN, LocalAddr: "127.0.0.1", LocalPort: 8080, RemoteAddr: "0.0.0.0", RemotePort: 0},
			{PID: 100, State: 5, LocalAddr: "127.0.0.1", LocalPort: 5001, RemoteAddr: "0.0.0.0", RemotePort: 0},
			{PID: 999, State: 5, LocalAddr: "127.0.0.1", LocalPort: 5002, RemoteAddr: "1.2.3.4", RemotePort: 80},
			{PID: 200, State: 5, LocalAddr: "127.0.0.1", LocalPort: 6000, RemoteAddr: "5.6.7.8", RemotePort: 53},
		},
		udp: []UDPEntry{
			{PID: 100, LocalAddr: "127.0.0.1", LocalPort: 7000},
			{PID: 999, LocalAddr: "127.0.0.1", LocalPort: 7001},
		},
	}

	m := NewMonitor(pids, reader, 0)
	if err := m.PollOnce(); err != nil {
		t.Fatalf("PollOnce: %v", err)
	}
	// Second poll must not duplicate anything.
	if err := m.PollOnce(); err != nil {
		t.Fatalf("PollOnce #2: %v", err)
	}

	snap := m.Snapshot()
	if len(snap.TCPEvents) != 2 {
		t.Fatalf("expected 2 tcp events, got %d: %+v", len(snap.TCPEvents), snap.TCPEvents)
	}
	if len(snap.UDPEvents) != 1 {
		t.Fatalf("expected 1 udp event, got %d: %+v", len(snap.UDPEvents), snap.UDPEvents)
	}
	if snap.TCPEvents[0].Image != `C:\a.exe` {
		t.Fatalf("image not filled: %+v", snap.TCPEvents[0])
	}
	if len(snap.JobPIDsSeen) != 2 || snap.JobPIDsSeen[0] != 100 || snap.JobPIDsSeen[1] != 200 {
		t.Fatalf("unexpected job pids seen: %v", snap.JobPIDsSeen)
	}

	// Snapshot must be a copy.
	snap.TCPEvents[0].PID = 0
	if m.Snapshot().TCPEvents[0].PID != 100 {
		t.Fatal("snapshot leaked internal state")
	}
}

type udpErrReader struct {
	tcp []TCPEntry
	err error
}

func (f *udpErrReader) ReadTCP() ([]TCPEntry, error) { return f.tcp, nil }
func (f *udpErrReader) ReadUDP() ([]UDPEntry, error) { return nil, f.err }

func TestPollOnce_UDPErrorKeepsTCPAndPIDs(t *testing.T) {
	pids := &fakePIDs{pids: []uint32{100}, images: map[uint32]string{100: `C:\a.exe`}}
	reader := &udpErrReader{
		tcp: []TCPEntry{
			{PID: 100, State: 5, LocalAddr: "127.0.0.1", LocalPort: 5000, RemoteAddr: "1.2.3.4", RemotePort: 443},
		},
		err: errors.New("udp table unavailable"),
	}
	m := NewMonitor(pids, reader, 0)
	if err := m.PollOnce(); err == nil {
		t.Fatal("expected PollOnce to surface the UDP read error")
	}
	snap := m.Snapshot()
	if len(snap.TCPEvents) != 1 {
		t.Fatalf("TCP rows must survive a UDP failure, got %+v", snap.TCPEvents)
	}
	if len(snap.UDPEvents) != 0 {
		t.Fatalf("no UDP rows expected, got %+v", snap.UDPEvents)
	}
	if len(snap.JobPIDsSeen) != 1 || snap.JobPIDsSeen[0] != 100 {
		t.Fatalf("pidsSeen must be recorded before the failure, got %v", snap.JobPIDsSeen)
	}
}

func TestPollOnce_AccumulatesJobPIDsSeen(t *testing.T) {
	pids := &fakePIDs{pids: []uint32{100}}
	m := NewMonitor(pids, &fakeReader{}, 0)
	if err := m.PollOnce(); err != nil {
		t.Fatalf("PollOnce: %v", err)
	}
	pids.pids = []uint32{100, 300}
	if err := m.PollOnce(); err != nil {
		t.Fatalf("PollOnce #2: %v", err)
	}
	snap := m.Snapshot()
	if len(snap.JobPIDsSeen) != 2 {
		t.Fatalf("expected accumulated pids, got %v", snap.JobPIDsSeen)
	}
}

func TestMonitor_StartStopIdempotent(t *testing.T) {
	m := NewMonitor(&fakePIDs{pids: []uint32{1}}, &fakeReader{}, 10*time.Millisecond)
	m.Start()
	m.Start()
	time.Sleep(30 * time.Millisecond)
	m.Stop()
	m.Stop()
}

func TestMonitor_StartPollsImmediately(t *testing.T) {
	// Regression: waiting for the first tick let short lived processes escape
	// the 50ms window. A one hour interval proves the immediate beat fires.
	pids := &fakePIDs{pids: []uint32{100}}
	reader := &fakeReader{tcp: []TCPEntry{
		{PID: 100, State: 5, LocalAddr: "127.0.0.1", LocalPort: 5000, RemoteAddr: "1.2.3.4", RemotePort: 443},
	}}
	m := NewMonitor(pids, reader, time.Hour)
	m.Start()
	defer m.Stop()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if len(m.Snapshot().TCPEvents) == 1 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("Start() did not poll immediately")
}

func TestWin32TableReader_RealTables(t *testing.T) {
	cases := []struct {
		name     string
		tcpNet   string
		udpNet   string
		bindAddr string
		wantAddr string
		optional bool
	}{
		{name: "IPv4", tcpNet: "tcp4", udpNet: "udp4", bindAddr: "127.0.0.1:0", wantAddr: "127.0.0.1"},
		{name: "IPv6", tcpNet: "tcp6", udpNet: "udp6", bindAddr: "[::1]:0", wantAddr: "::1", optional: true},
	}

	self := uint32(os.Getpid())
	r := NewWin32TableReader()

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ln, err := net.Listen(tc.tcpNet, tc.bindAddr)
			if err != nil {
				if tc.optional {
					t.Skipf("%s loopback unavailable: %v", tc.name, err)
				}
				t.Fatalf("listen %s: %v", tc.tcpNet, err)
			}
			defer ln.Close()
			go func() {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				defer c.Close()
				_, _ = io.Copy(io.Discard, c)
			}()

			conn, err := net.Dial(tc.tcpNet, ln.Addr().String())
			if err != nil {
				t.Fatalf("dial %s: %v", tc.tcpNet, err)
			}
			defer conn.Close()
			localPort := conn.LocalAddr().(*net.TCPAddr).Port

			pc, err := net.ListenPacket(tc.udpNet, tc.bindAddr)
			if err != nil {
				t.Fatalf("listen %s: %v", tc.udpNet, err)
			}
			defer pc.Close()
			udpPort := pc.LocalAddr().(*net.UDPAddr).Port

			tcpRows, err := r.ReadTCP()
			if err != nil {
				t.Fatalf("ReadTCP: %v", err)
			}
			foundTCP := false
			for _, row := range tcpRows {
				if row.PID == self && int(row.LocalPort) == localPort && row.RemoteAddr == tc.wantAddr {
					foundTCP = true
				}
			}
			if !foundTCP {
				t.Fatalf("own %s tcp connection (pid=%d port=%d) not found in %d rows", tc.name, self, localPort, len(tcpRows))
			}

			udpRows, err := r.ReadUDP()
			if err != nil {
				t.Fatalf("ReadUDP: %v", err)
			}
			foundUDP := false
			for _, row := range udpRows {
				if row.PID == self && int(row.LocalPort) == udpPort && row.LocalAddr == tc.wantAddr {
					foundUDP = true
				}
			}
			if !foundUDP {
				t.Fatalf("own %s udp socket (pid=%d port=%d) not found in %d rows", tc.name, self, udpPort, len(udpRows))
			}
		})
	}
}

func TestPollOnce_FiltersUnspecifiedIPv6AndKeepsIPv6Bypass(t *testing.T) {
	pids := &fakePIDs{pids: []uint32{100}, images: map[uint32]string{100: `C:\gemini.exe`}}
	reader := &fakeReader{
		tcp: []TCPEntry{
			{PID: 100, State: 5, LocalAddr: "::1", LocalPort: 5000, RemoteAddr: "2404:6800:4005:81b::200e", RemotePort: 443},
			{PID: 100, State: 5, LocalAddr: "::", LocalPort: 5001, RemoteAddr: "::", RemotePort: 0},
			{PID: 100, State: MIB_TCP_STATE_LISTEN, LocalAddr: "::", LocalPort: 8080, RemoteAddr: "::", RemotePort: 0},
		},
		udp: []UDPEntry{
			{PID: 100, LocalAddr: "::", LocalPort: 7000},
		},
	}

	m := NewMonitor(pids, reader, 0)
	if err := m.PollOnce(); err != nil {
		t.Fatalf("PollOnce: %v", err)
	}
	snap := m.Snapshot()
	if len(snap.TCPEvents) != 1 || snap.TCPEvents[0].RemoteAddr != "2404:6800:4005:81b::200e" {
		t.Fatalf("expected 1 ipv6 tcp event, got %+v", snap.TCPEvents)
	}
	if len(snap.UDPEvents) != 1 || snap.UDPEvents[0].LocalAddr != "::" {
		t.Fatalf("expected 1 ipv6 udp event, got %+v", snap.UDPEvents)
	}
}

