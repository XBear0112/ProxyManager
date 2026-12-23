//go:build windows

package nettable

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	afInet              = 2
	afInet6             = 23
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

func readTable(proc *windows.LazyProc, af, tableClass uint32) ([]byte, error) {
	size := uint32(64 * 1024)
	for attempt := 0; attempt < maxTableTries; attempt++ {
		buf := make([]byte, size)
		r1, _, _ := proc.Call(
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(unsafe.Pointer(&size)),
			1,
			uintptr(af),
			uintptr(tableClass),
			0,
		)
		runtime.KeepAlive(buf)
		rc := uint32(r1)
		if rc == 0 {
			return buf, nil
		}
		if rc != errorInsufficient {
			return nil, fmt.Errorf("nettable: table call (af=%d) failed with %d", af, rc)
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

func ipv6String(raw []byte) string {
	var b [16]byte
	copy(b[:], raw)
	// Unmap normalises IPv4-mapped IPv6 addresses (::ffff:127.0.0.1 -> 127.0.0.1)
	// so probe-port and system-proxy matching stays consistent across families.
	return netip.AddrFrom16(b).Unmap().String()
}

func ntohPort(raw uint32) uint16 {
	v := raw & 0xFFFF
	return uint16((v&0xFF)<<8 | (v>>8)&0xFF)
}

func parseTCPv4(buf []byte) []TCPEntry {
	if len(buf) < 4 {
		return nil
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
	return rows
}

func parseTCPv6(buf []byte) []TCPEntry {
	if len(buf) < 4 {
		return nil
	}
	count := binary.LittleEndian.Uint32(buf[0:4])
	// MIB_TCP6ROW_OWNER_PID:
	//   ucLocalAddr[16], dwLocalScopeId(4), dwLocalPort(4),
	//   ucRemoteAddr[16], dwRemoteScopeId(4), dwRemotePort(4),
	//   dwState(4), dwOwningPid(4) => 56 bytes.
	const rowSize = 56
	rows := make([]TCPEntry, 0, count)
	for i := uint32(0); i < count; i++ {
		off := 4 + int(i)*rowSize
		if off+rowSize > len(buf) {
			break
		}
		rows = append(rows, TCPEntry{
			Protocol:   "TCP",
			LocalAddr:  ipv6String(buf[off : off+16]),
			LocalPort:  ntohPort(binary.LittleEndian.Uint32(buf[off+20 : off+24])),
			RemoteAddr: ipv6String(buf[off+24 : off+40]),
			RemotePort: ntohPort(binary.LittleEndian.Uint32(buf[off+44 : off+48])),
			State:      binary.LittleEndian.Uint32(buf[off+48 : off+52]),
			PID:        binary.LittleEndian.Uint32(buf[off+52 : off+56]),
		})
	}
	return rows
}

func parseUDPv4(buf []byte) []UDPEntry {
	if len(buf) < 4 {
		return nil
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
	return rows
}

func parseUDPv6(buf []byte) []UDPEntry {
	if len(buf) < 4 {
		return nil
	}
	count := binary.LittleEndian.Uint32(buf[0:4])
	// MIB_UDP6ROW_OWNER_PID:
	//   ucLocalAddr[16], dwLocalScopeId(4), dwLocalPort(4), dwOwningPid(4) => 28 bytes.
	const rowSize = 28
	rows := make([]UDPEntry, 0, count)
	for i := uint32(0); i < count; i++ {
		off := 4 + int(i)*rowSize
		if off+rowSize > len(buf) {
			break
		}
		rows = append(rows, UDPEntry{
			Protocol:  "UDP",
			LocalAddr: ipv6String(buf[off : off+16]),
			LocalPort: ntohPort(binary.LittleEndian.Uint32(buf[off+20 : off+24])),
			PID:       binary.LittleEndian.Uint32(buf[off+24 : off+28]),
		})
	}
	return rows
}

func readDualFamily[T any](proc *windows.LazyProc, class uint32, parse4, parse6 func([]byte) []T) ([]T, error) {
	buf4, err4 := readTable(proc, afInet, class)
	buf6, err6 := readTable(proc, afInet6, class)
	if err4 != nil && err6 != nil {
		return nil, errors.Join(err4, err6)
	}
	var rows []T
	if err4 == nil {
		rows = append(rows, parse4(buf4)...)
	}
	if err6 == nil {
		rows = append(rows, parse6(buf6)...)
	}
	return rows, nil
}

// ReadTCP returns every IPv4 and IPv6 TCP row with its owning PID.
func (r *Win32TableReader) ReadTCP() ([]TCPEntry, error) {
	return readDualFamily(procGetExtendedTcpTable, tcpTableOwnerPIDAll, parseTCPv4, parseTCPv6)
}

// ReadUDP returns every IPv4 and IPv6 UDP socket with its owning PID.
func (r *Win32TableReader) ReadUDP() ([]UDPEntry, error) {
	return readDualFamily(procGetExtendedUdpTable, udpTableOwnerPID, parseUDPv4, parseUDPv6)
}
