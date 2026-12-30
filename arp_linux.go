package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"syscall"
	"time"
)

// arpGap spaces out broadcasts so that access points do not drop them.
const arpGap = time.Millisecond

// arpScan asks every address in the subnet for its hardware address and returns
// those that answered. It sends its own requests instead of reading the kernel's
// neighbour table, which also keeps entries for hosts that have already left.
func arpScan(s subnet, attempts int, wait time.Duration) ([]netip.Addr, error) {
	proto := htons(syscall.ETH_P_ARP)
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, int(proto))
	if err != nil {
		err = os.NewSyscallError("ARP socket", err)
		if errors.Is(err, os.ErrPermission) {
			return nil, fmt.Errorf("%w\n%w", err, errNeedRoot)
		}
		return nil, err
	}
	defer syscall.Close(fd)
	if err := syscall.Bind(fd, &syscall.SockaddrLinklayer{Protocol: proto, Ifindex: s.ifi.Index}); err != nil {
		return nil, os.NewSyscallError("bind ARP socket", err)
	}
	broadcast := &syscall.SockaddrLinklayer{
		Protocol: proto,
		Ifindex:  s.ifi.Index,
		Halen:    6,
		Addr:     [8]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
	}

	pending := map[netip.Addr]bool{}
	for _, a := range s.targets() {
		pending[a] = true
	}
	var found []netip.Addr
	buf := make([]byte, 1500)
	for range attempts {
		for a := range pending {
			if err := syscall.Sendto(fd, arpRequestPacket(s, a), 0, broadcast); err != nil {
				return nil, os.NewSyscallError("send ARP request", err)
			}
			time.Sleep(arpGap)
		}
		deadline := time.Now().Add(wait)
		for len(pending) > 0 {
			left := time.Until(deadline)
			if left < time.Millisecond { // a zero timeout would block forever
				break
			}
			tv := syscall.NsecToTimeval(left.Nanoseconds())
			if err := syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv); err != nil {
				return nil, os.NewSyscallError("set ARP timeout", err)
			}
			n, _, err := syscall.Recvfrom(fd, buf, 0)
			if err == syscall.EAGAIN || err == syscall.EINTR {
				continue // the deadline check above ends the loop
			}
			if err != nil {
				return nil, os.NewSyscallError("receive ARP reply", err)
			}
			if a, ok := parseARPReply(buf[:n], s); ok && pending[a] {
				delete(pending, a)
				found = append(found, a)
			}
		}
	}
	return found, nil
}

// htons returns v in network byte order, as AF_PACKET expects.
func htons(v uint16) uint16 {
	return binary.NativeEndian.Uint16([]byte{byte(v >> 8), byte(v)})
}
