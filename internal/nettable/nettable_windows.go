//go:build windows

package nettable

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	afInet              = 2
	tcpTableOwnerPIDAll = 5
	udpTableOwnerPID    = 1
	errorInsufficient   = 122

	maxTableBytes = 32 * 1024 * 1024
	maxTableTries = 8
)

var (
	iphlpapi                = windows.NewLazySystemDLL("iphlpapi.dll")
	procGetExtendedTcpTable = iphlpapi.NewProc("GetExtendedTcpTable")
	procGetExtendedUdpTable = iphlpapi.NewProc("GetExtendedUdpTable")
)

// Win32TableReader reads the owner-PID connection tables through iphlpapi.dll.
// No administrator rights are required.
type Win32TableReader struct{}

// NewWin32TableReader returns the real Win32 table reader.
func NewWin32TableReader() *Win32TableReader { return &Win32TableReader{} }

func readTable(proc *windows.LazyProc, tableClass uint32) ([]byte, error) {
	size := uint32(64 * 1024)
	for attempt := 0; attempt < maxTableTries; attempt++ {
		buf := make([]byte, size)
		r1, _, _ := proc.Call(
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(unsafe.Pointer(&size)),
			1,
			uintptr(afInet),
			uintptr(tableClass),
			0,
		)
		runtime.KeepAlive(buf)
		rc := uint32(r1)
		if rc == 0 {
			return buf, nil
		}
		if rc != errorInsufficient {
			return nil, fmt.Errorf("nettable: table call failed with %d", rc)
		}
		if size == 0 {
			size = 64 * 1024
		}
		if size > maxTableBytes {
			return nil, errors.New("nettable: table larger than safety limit")
		}
		next := size * 2
		if next > maxTableBytes {
			next = maxTableBytes
		}
		size = next
	}
	return nil, errors.New("nettable: table kept growing")
}

func ipv4String(raw uint32) string {
	b := []byte{byte(raw), byte(raw >> 8), byte(raw >> 16), byte(raw >> 24)}
	return net.IP(b).String()
}

func ntohPort(raw uint32) uint16 {
	v := raw & 0xFFFF
	return uint16((v&0xFF)<<8 | (v>>8)&0xFF)
}

// ReadTCP returns every IPv4 TCP row with its owning PID.
func (r *Win32TableReader) ReadTCP() ([]TCPEntry, error) {
	buf, err := readTable(procGetExtendedTcpTable, tcpTableOwnerPIDAll)
	if err != nil {
		return nil, err
	}
	if len(buf) < 4 {
		return nil, nil
	}
	count := binary.LittleEndian.Uint32(buf[0:4])
	const rowSize = 24
	rows := make([]TCPEntry, 0, count)
	for i := uint32(0); i < count; i++ {
		off := 4 + int(i)*rowSize
		if off+rowSize > len(buf) {
			break
		}
		rows = append(rows, TCPEntry{
			Protocol:   "TCP",
			State:      binary.LittleEndian.Uint32(buf[off : off+4]),
			LocalAddr:  ipv4String(binary.LittleEndian.Uint32(buf[off+4 : off+8])),
			LocalPort:  ntohPort(binary.LittleEndian.Uint32(buf[off+8 : off+12])),
			RemoteAddr: ipv4String(binary.LittleEndian.Uint32(buf[off+12 : off+16])),
			RemotePort: ntohPort(binary.LittleEndian.Uint32(buf[off+16 : off+20])),
			PID:        binary.LittleEndian.Uint32(buf[off+20 : off+24]),
		})
	}
	return rows, nil
}

// ReadUDP returns every IPv4 UDP socket with its owning PID.
func (r *Win32TableReader) ReadUDP() ([]UDPEntry, error) {
	buf, err := readTable(procGetExtendedUdpTable, udpTableOwnerPID)
	if err != nil {
		return nil, err
	}
	if len(buf) < 4 {
		return nil, nil
	}
	count := binary.LittleEndian.Uint32(buf[0:4])
	const rowSize = 12
	rows := make([]UDPEntry, 0, count)
	for i := uint32(0); i < count; i++ {
		off := 4 + int(i)*rowSize
		if off+rowSize > len(buf) {
			break
		}
		rows = append(rows, UDPEntry{
			Protocol:  "UDP",
			LocalAddr: ipv4String(binary.LittleEndian.Uint32(buf[off : off+4])),
			LocalPort: ntohPort(binary.LittleEndian.Uint32(buf[off+4 : off+8])),
			PID:       binary.LittleEndian.Uint32(buf[off+8 : off+12]),
		})
	}
	return rows, nil
}
