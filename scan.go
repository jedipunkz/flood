package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
)

// minScanBits caps a scan at a /22 (1022 hosts), so that a scan of something like a
// Docker /16 cannot broadcast tens of thousands of requests.
const minScanBits = 22

const (
	arpRequest = 1
	arpReply   = 2
	arpLen     = 28 // Ethernet/IPv4 ARP packet
)

// subnet is the directly connected network to scan.
type subnet struct {
	ifi    *net.Interface
	prefix netip.Prefix // Addr() is our own address
}

// localSubnet finds the network on cfg.ifi, or on the interface the routing
// table picks for the multicast group.
func localSubnet(cfg config) (subnet, error) {
	if cfg.ifi != nil {
		prefixes, err := ipv4Prefixes(cfg.ifi)
		if err != nil {
			return subnet{}, err
		}
		if len(prefixes) == 0 {
			return subnet{}, fmt.Errorf("interface %s has no IPv4 address", cfg.ifi.Name)
		}
		return checkSubnet(subnet{cfg.ifi, prefixes[0]})
	}

	// Connecting a UDP socket sends nothing; it only reveals the source address.
	conn, err := net.Dial("udp4", netip.AddrPortFrom(cfg.group, 9).String())
	if err != nil {
		return subnet{}, fmt.Errorf("find interface: %w", err)
	}
	defer conn.Close()
	self, _ := addrOf(conn.LocalAddr())
	ifis, err := net.Interfaces()
	if err != nil {
		return subnet{}, err
	}
	for _, ifi := range ifis {
		prefixes, err := ipv4Prefixes(&ifi)
		if err != nil {
			return subnet{}, err
		}
		for _, p := range prefixes {
			if p.Addr() == self {
				return checkSubnet(subnet{&ifi, p})
			}
		}
	}
	return subnet{}, fmt.Errorf("no interface has address %s", self)
}

func ipv4Prefixes(ifi *net.Interface) ([]netip.Prefix, error) {
	addrs, err := ifi.Addrs()
	if err != nil {
		return nil, fmt.Errorf("addresses of %s: %w", ifi.Name, err)
	}
	var out []netip.Prefix
	for _, a := range addrs {
		if p, err := netip.ParsePrefix(a.String()); err == nil && p.Addr().Is4() {
			out = append(out, p)
		}
	}
	return out, nil
}

func checkSubnet(s subnet) (subnet, error) {
	if len(s.ifi.HardwareAddr) != 6 {
		return s, fmt.Errorf("ARP needs an Ethernet or Wi-Fi interface, %s is not one", s.ifi.Name)
	}
	if s.prefix.Bits() < minScanBits {
		return s, fmt.Errorf("%s on %s is too large to scan (limit /%d)", s.prefix.Masked(), s.ifi.Name, minScanBits)
	}
	return s, nil
}

// targets lists every host address in the subnet except our own.
func (s subnet) targets() []netip.Addr {
	var out []netip.Addr
	network := s.prefix.Masked()
	for a := network.Addr(); network.Contains(a); a = a.Next() {
		isNetwork := a == network.Addr()
		isBroadcast := !network.Contains(a.Next())
		// A /31 has neither a network nor a broadcast address (RFC 3021).
		if a == s.prefix.Addr() || (s.prefix.Bits() < 31 && (isNetwork || isBroadcast)) {
			continue
		}
		out = append(out, a)
	}
	return out
}

func arpRequestPacket(s subnet, target netip.Addr) []byte {
	b := make([]byte, 0, arpLen)
	b = binary.BigEndian.AppendUint16(b, 1)      // hardware type: Ethernet
	b = binary.BigEndian.AppendUint16(b, 0x0800) // protocol type: IPv4
	b = append(b, 6, 4)                          // address lengths
	b = binary.BigEndian.AppendUint16(b, arpRequest)
	b = append(b, s.ifi.HardwareAddr...)
	b = append(b, s.prefix.Addr().AsSlice()...)
	b = append(b, make([]byte, 6)...) // target hardware address: unknown
	return append(b, target.AsSlice()...)
}

// parseARPReply returns the sender if b is an ARP reply addressed to us.
func parseARPReply(b []byte, s subnet) (netip.Addr, bool) {
	if len(b) < arpLen ||
		!bytes.Equal(b[:6], []byte{0, 1, 8, 0, 6, 4}) ||
		binary.BigEndian.Uint16(b[6:]) != arpReply ||
		!bytes.Equal(b[18:24], s.ifi.HardwareAddr) ||
		!bytes.Equal(b[24:28], s.prefix.Addr().AsSlice()) {
		return netip.Addr{}, false
	}
	return netip.AddrFrom4([4]byte(b[14:18])), true
}

var errNeedRoot = errors.New("run it with sudo, or grant the capability once: sudo setcap cap_net_raw+ep <path to flood>")
