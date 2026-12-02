//go:build linux

package process

// Installed into a copy of sing-box's common/process by the build, next to the
// searcher it adds to (buildtools: find_singbox_udp_owners_in_proc).
//
// The searcher asks the kernel for the socket of a flow over netlink. A kernel
// built without udp_diag answers a UDP query with nothing, so no UDP flow had
// an owner there: none matched an application rule, and this app's own UDP,
// which only its owner keeps out of the tunnel, went back into the tunnel it
// carries. /proc/net lists the same sockets on every kernel, and is read when
// netlink has found nobody.

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"net/netip"
	"os"
	"strconv"
	"strings"

	N "github.com/sagernet/sing/common/network"
)

// fcaeSocketFromProc finds the UDP socket that sends from source.
func fcaeSocketFromProc(network string, source netip.AddrPort) (inode, uid uint32, err error) {
	if network != N.NetworkUDP {
		return 0, 0, ErrNotFound
	}
	address := source.Addr().Unmap()
	tables := []string{"/proc/net/udp6"}
	if address.Is4() {
		// A dual-stack socket that sends IPv4 is listed with the IPv6 ones.
		tables = []string{"/proc/net/udp", "/proc/net/udp6"}
	}
	var unbound *[2]uint32
	for _, name := range tables {
		table, openErr := os.Open(name)
		if openErr != nil {
			continue
		}
		lines := bufio.NewScanner(table)
		lines.Scan() // the column names
		for lines.Scan() {
			local, socketInode, socketUID, ok := fcaeProcSocket(lines.Text())
			if !ok || local.Port() != source.Port() {
				continue
			}
			if local.Addr() == address {
				table.Close()
				return socketInode, socketUID, nil
			}
			// A socket that was never bound to an address sends from any.
			if local.Addr().IsUnspecified() && unbound == nil {
				unbound = &[2]uint32{socketInode, socketUID}
			}
		}
		table.Close()
	}
	if unbound != nil {
		return unbound[0], unbound[1], nil
	}
	return 0, 0, ErrNotFound
}

// fcaeProcSocket reads the local address, the inode and the owner's user ID
// from a line of /proc/net/udp or /proc/net/udp6:
//
//	sl  local_address rem_address st tx_queue:rx_queue tr:tm->when retrnsmt uid timeout inode ...
func fcaeProcSocket(line string) (local netip.AddrPort, inode, uid uint32, ok bool) {
	fields := strings.Fields(line)
	if len(fields) < 10 {
		return
	}
	addressText, portText, found := strings.Cut(fields[1], ":")
	if !found {
		return
	}
	raw, err := hex.DecodeString(addressText)
	if err != nil || len(raw) != 4 && len(raw) != 16 {
		return
	}
	// The kernel prints each 32-bit word of the address as a number.
	for word := 0; word < len(raw); word += 4 {
		binary.NativeEndian.PutUint32(raw[word:], binary.BigEndian.Uint32(raw[word:]))
	}
	address, _ := netip.AddrFromSlice(raw)
	port, err := strconv.ParseUint(portText, 16, 16)
	if err != nil {
		return
	}
	socketUID, err := strconv.ParseUint(fields[7], 10, 32)
	if err != nil {
		return
	}
	socketInode, err := strconv.ParseUint(fields[9], 10, 64)
	if err != nil {
		return
	}
	return netip.AddrPortFrom(address.Unmap(), uint16(port)), uint32(socketInode), uint32(socketUID), true
}
