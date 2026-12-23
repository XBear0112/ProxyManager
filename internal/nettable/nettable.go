package nettable

import (
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"
)

// MIB_TCP_STATE_LISTEN is the only TCP state we ignore: a listening socket is
// not evidence of a proxy bypass.
const MIB_TCP_STATE_LISTEN = 2

// DefaultPollInterval is the connection-table polling cadence used when the
// caller does not provide one. Single source of truth for every package.
const DefaultPollInterval = 50 * time.Millisecond

// TCPEntry mirrors one MIB_TCPROW_OWNER_PID row.
type TCPEntry struct {
	Protocol   string `json:"protocol"`
	State      uint32 `json:"state"`
	LocalAddr  string `json:"local_addr"`
	LocalPort  uint16 `json:"local_port"`
	RemoteAddr string `json:"remote_addr"`
	RemotePort uint16 `json:"remote_port"`
	PID        uint32 `json:"pid"`
	Image      string `json:"image"`
}

// UDPEntry mirrors one MIB_UDPROW_OWNER_PID row. Windows exposes no remote
// peer for UDP sockets, so only the local bind is known.
type UDPEntry struct {
	Protocol  string `json:"protocol"`
	LocalAddr string `json:"local_addr"`
	LocalPort uint16 `json:"local_port"`
	PID       uint32 `json:"pid"`
	Image     string `json:"image"`
}

// TableReader is the injectable seam over the Win32 connection tables.
type TableReader interface {
	ReadTCP() ([]TCPEntry, error)
	ReadUDP() ([]UDPEntry, error)
}

// PIDProvider is the injectable seam over the Job Object process tree.
type PIDProvider interface {
	ListPIDs() ([]uint32, error)
	QueryProcessImageName(pid uint32) (string, error)
}

// Snapshot is a copy of everything the monitor has observed so far.
type Snapshot struct {
	TCPEvents   []TCPEntry
	UDPEvents   []UDPEntry
	JobPIDsSeen []uint32
}

// Monitor polls the connection tables and keeps only rows owned by PIDs that
// belong to the tracked Job Object.
type Monitor struct {
	pids     PIDProvider
	reader   TableReader
	interval time.Duration

	mu       sync.Mutex
	tcp      []TCPEntry
	udp      []UDPEntry
	seen     map[string]struct{}
	pidsSeen map[uint32]struct{}

	stopCh  chan struct{}
	doneCh  chan struct{}
	running bool
}

// NewMonitor builds a monitor; interval <= 0 falls back to DefaultPollInterval.
func NewMonitor(pids PIDProvider, reader TableReader, interval time.Duration) *Monitor {
	if interval <= 0 {
		interval = DefaultPollInterval
	}
	return &Monitor{
		pids:     pids,
		reader:   reader,
		interval: interval,
		seen:     make(map[string]struct{}),
		pidsSeen: make(map[uint32]struct{}),
	}
}

// PollOnce performs one deterministic read/filter pass. It never sleeps, so
// seam tests can drive it directly.
func (m *Monitor) PollOnce() error {
	pids, err := m.pids.ListPIDs()
	if err != nil {
		return err
	}
	if len(pids) == 0 {
		return nil
	}
	pidSet := make(map[uint32]struct{}, len(pids))
	for _, p := range pids {
		pidSet[p] = struct{}{}
	}

	// TCP and UDP are read independently: a failing ReadUDP must not discard
	// the PIDs seen in this beat nor the TCP rows already collected
	// (l1_probe.py:561-585 records both before reporting the error).
	tcpRows, tcpErr := m.reader.ReadTCP()
	udpRows, udpErr := m.reader.ReadUDP()

	m.mu.Lock()
	defer m.mu.Unlock()

	for _, p := range pids {
		m.pidsSeen[p] = struct{}{}
	}

	if tcpErr == nil {
		for _, row := range tcpRows {
			if _, ok := pidSet[row.PID]; !ok {
				continue
			}
			if row.State == MIB_TCP_STATE_LISTEN {
				continue
			}
			if (row.RemoteAddr == "0.0.0.0" || row.RemoteAddr == "::") && row.RemotePort == 0 {
				continue
			}
			key := fmt.Sprintf("TCP|%d|%s|%d|%s|%d", row.PID, row.LocalAddr, row.LocalPort, row.RemoteAddr, row.RemotePort)
			if _, dup := m.seen[key]; dup {
				continue
			}
			m.seen[key] = struct{}{}
			row.Protocol = "TCP"
			row.Image = m.imageOf(row.PID)
			m.tcp = append(m.tcp, row)
		}
	}

	if udpErr == nil {
		for _, row := range udpRows {
			if _, ok := pidSet[row.PID]; !ok {
				continue
			}
			key := fmt.Sprintf("UDP|%d|%s|%d", row.PID, row.LocalAddr, row.LocalPort)
			if _, dup := m.seen[key]; dup {
				continue
			}
			m.seen[key] = struct{}{}
			row.Protocol = "UDP"
			row.Image = m.imageOf(row.PID)
			m.udp = append(m.udp, row)
		}
	}
	return errors.Join(tcpErr, udpErr)
}

// imageOf never fails the poll: an unresolvable image just stays empty.
func (m *Monitor) imageOf(pid uint32) string {
	name, err := m.pids.QueryProcessImageName(pid)
	if err != nil {
		return ""
	}
	return name
}

// Start begins background polling; calling it twice is a no-op.
func (m *Monitor) Start() {
	m.mu.Lock()
	if m.running {
		m.mu.Unlock()
		return
	}
	stopCh := make(chan struct{})
	doneCh := make(chan struct{})
	m.stopCh, m.doneCh, m.running = stopCh, doneCh, true
	m.mu.Unlock()

	go func() {
		defer close(doneCh)
		// Immediate first beat (same as l1_probe.py): a short lived process
		// must not be missed before the first tick.
		_ = m.PollOnce()
		ticker := time.NewTicker(m.interval)
		defer ticker.Stop()
		for {
			select {
			case <-stopCh:
				return
			case <-ticker.C:
				_ = m.PollOnce()
			}
		}
	}()
}

// Stop halts background polling; it is idempotent.
func (m *Monitor) Stop() {
	m.mu.Lock()
	if !m.running {
		m.mu.Unlock()
		return
	}
	stopCh, doneCh := m.stopCh, m.doneCh
	m.running = false
	m.stopCh, m.doneCh = nil, nil
	m.mu.Unlock()

	close(stopCh)
	<-doneCh
}

// Snapshot returns a defensive copy of the accumulated state.
func (m *Monitor) Snapshot() Snapshot {
	m.mu.Lock()
	defer m.mu.Unlock()

	snap := Snapshot{
		TCPEvents:   make([]TCPEntry, len(m.tcp)),
		UDPEvents:   make([]UDPEntry, len(m.udp)),
		JobPIDsSeen: make([]uint32, 0, len(m.pidsSeen)),
	}
	copy(snap.TCPEvents, m.tcp)
	copy(snap.UDPEvents, m.udp)
	for p := range m.pidsSeen {
		snap.JobPIDsSeen = append(snap.JobPIDsSeen, p)
	}
	sort.Slice(snap.JobPIDsSeen, func(i, j int) bool { return snap.JobPIDsSeen[i] < snap.JobPIDsSeen[j] })
	return snap
}
