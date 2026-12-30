package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"
	"unicode"

	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/net/ipv4"
)

const (
	dnsTimeout   = 2 * time.Second
	mdnsWait     = time.Second // per attempt
	mdnsAttempts = 2           // UDP multicast is lossy, especially on Wi-Fi
)

var mdnsGroup = &net.UDPAddr{IP: net.IPv4(224, 0, 0, 251), Port: 5353}

// resolve looks names up by reverse DNS, then asks the remaining hosts
// themselves over mDNS. Names it found are returned even alongside an error.
func resolve(addrs []netip.Addr, ifi *net.Interface) (map[netip.Addr]string, error) {
	names := reverseDNS(addrs)
	pending := map[netip.Addr]bool{}
	for _, a := range addrs {
		if names[a] == "" {
			pending[a] = true
		}
	}
	if len(pending) == 0 {
		return names, nil
	}
	return names, reverseMDNS(pending, ifi, names)
}

func reverseDNS(addrs []netip.Addr) map[netip.Addr]string {
	ctx, cancel := context.WithTimeout(context.Background(), dnsTimeout)
	defer cancel()
	var (
		mu    sync.Mutex
		wg    sync.WaitGroup
		names = map[netip.Addr]string{}
	)
	for _, a := range addrs {
		wg.Go(func() {
			// Failure just means "no name here"; mDNS is tried next.
			found, err := net.DefaultResolver.LookupAddr(ctx, a.String())
			if err != nil || len(found) == 0 {
				return
			}
			mu.Lock()
			defer mu.Unlock()
			names[a] = cleanName(found[0])
		})
	}
	wg.Wait()
	return names
}

// reverseMDNS moves every host that answers from pending into names.
func reverseMDNS(pending map[netip.Addr]bool, ifi *net.Interface, names map[netip.Addr]string) error {
	// Wildcard bind because the outgoing interface may be chosen by the kernel.
	// The port is ephemeral, which makes responders answer by unicast
	// (RFC 6762 section 6.7), so there is no need to join the group.
	conn, err := net.ListenPacket("udp4", "0.0.0.0:0")
	if err != nil {
		return err
	}
	defer conn.Close()
	if ifi != nil {
		if err := ipv4.NewPacketConn(conn).SetMulticastInterface(ifi); err != nil {
			return fmt.Errorf("select interface %s: %w", ifi.Name, err)
		}
	}

	buf := make([]byte, 9000) // maximum mDNS message size
	for range mdnsAttempts {
		for a := range pending {
			q, err := ptrQuery(a)
			if err != nil {
				return err
			}
			if _, err := conn.WriteTo(q, mdnsGroup); err != nil {
				return fmt.Errorf("send mDNS query: %w", err)
			}
		}
		if err := conn.SetReadDeadline(time.Now().Add(mdnsWait)); err != nil {
			return err
		}
		for len(pending) > 0 {
			n, peer, err := conn.ReadFrom(buf)
			if errors.Is(err, os.ErrDeadlineExceeded) {
				break
			}
			if err != nil {
				return fmt.Errorf("receive mDNS reply: %w", err)
			}
			// Accept a name only from the host it belongs to.
			a, ok := addrOf(peer)
			if !ok || !pending[a] {
				continue
			}
			if name := ptrAnswer(buf[:n], a); name != "" {
				names[a] = name
				delete(pending, a)
			}
		}
	}
	return nil
}

func reverseName(a netip.Addr) string {
	b := a.As4()
	return fmt.Sprintf("%d.%d.%d.%d.in-addr.arpa.", b[3], b[2], b[1], b[0])
}

func ptrQuery(a netip.Addr) ([]byte, error) {
	name, err := dnsmessage.NewName(reverseName(a))
	if err != nil {
		return nil, err
	}
	msg := dnsmessage.Message{Questions: []dnsmessage.Question{{
		Name: name, Type: dnsmessage.TypePTR, Class: dnsmessage.ClassINET,
	}}}
	return msg.Pack()
}

// ptrAnswer returns the name in b's PTR record for a, or "".
func ptrAnswer(b []byte, a netip.Addr) string {
	var msg dnsmessage.Message
	if err := msg.Unpack(b); err != nil || !msg.Response {
		return ""
	}
	for _, r := range msg.Answers {
		ptr, ok := r.Body.(*dnsmessage.PTRResource)
		if ok && strings.EqualFold(r.Header.Name.String(), reverseName(a)) {
			return cleanName(ptr.PTR.String())
		}
	}
	return ""
}

// cleanName drops the trailing dot and any non-printable characters: names come
// from the network and must not carry terminal escape sequences.
func cleanName(s string) string {
	return strings.TrimSuffix(strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) {
			return -1
		}
		return r
	}, s), ".")
}
