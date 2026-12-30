package main

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
)

const protocolICMP = 1

// via is a way a host was found.
type via byte

const (
	viaMulticast via = iota
	viaUnicast
	viaARP
	viaCount
)

var viaNames = [viaCount]string{"multicast", "unicast", "arp"}

type host struct {
	minRTT time.Duration // meaningful only if seqs is not empty
	seqs   map[int]bool  // answered sequence numbers; a set, so duplicates count once
	via    [viaCount]bool
}

func (h *host) foundBy() string {
	var out []string
	for v, ok := range h.via {
		if ok {
			out = append(out, viaNames[v])
		}
	}
	return strings.Join(out, ",")
}

func hostAt(hosts map[netip.Addr]*host, a netip.Addr) *host {
	h := hosts[a]
	if h == nil {
		h = &host{seqs: map[int]bool{}}
		hosts[a] = h
	}
	return h
}

// listen opens an ICMP socket, preferring the unprivileged datagram kind and
// falling back to a raw socket (root or CAP_NET_RAW).
func listen() (conn *icmp.PacketConn, datagram bool, err error) {
	conn, dgramErr := icmp.ListenPacket("udp4", "0.0.0.0")
	if dgramErr == nil {
		return conn, true, nil
	}
	conn, err = icmp.ListenPacket("ip4:icmp", "0.0.0.0")
	if errors.Is(err, os.ErrPermission) {
		return nil, false, fmt.Errorf("%w\n%w", err, errNeedRoot)
	}
	if err != nil {
		return nil, false, errors.Join(dgramErr, err)
	}
	return conn, false, nil
}

// prober sends echo requests and recognises the replies to them.
type prober struct {
	conn     *icmp.PacketConn
	datagram bool
	start    time.Time
	// token marks our requests. ICMP IDs are not enough: the kernel rewrites
	// them on datagram sockets, and a raw socket also sees replies meant for
	// other processes.
	token []byte
}

// probe pings the group, plus each neighbor individually, cfg.count times and
// adds the hosts that reply to hosts.
func probe(cfg config, neighbors []netip.Addr, hosts map[netip.Addr]*host, stderr io.Writer) error {
	conn, datagram, err := listen()
	if err != nil {
		return err
	}
	defer conn.Close()
	if cfg.ifi != nil {
		if err := conn.IPv4PacketConn().SetMulticastInterface(cfg.ifi); err != nil {
			return fmt.Errorf("select interface %s: %w", cfg.ifi.Name, err)
		}
	}
	p := prober{conn: conn, datagram: datagram, start: time.Now(), token: make([]byte, 16)}
	rand.Read(p.token) // never fails (crypto/rand aborts the program instead)

	for seq := range cfg.count {
		if err := p.send(cfg.group, viaMulticast, seq); err != nil {
			return err
		}
		for _, a := range neighbors {
			// One unreachable neighbor must not hide the others.
			if err := p.send(a, viaUnicast, seq); err != nil {
				fmt.Fprintln(stderr, "flood:", err)
			}
		}
		if err := p.collect(cfg, hosts); err != nil {
			return err
		}
	}
	return nil
}

func (p *prober) send(to netip.Addr, v via, seq int) error {
	b, err := p.request(v, seq, time.Since(p.start))
	if err != nil {
		return err
	}
	var dst net.Addr = &net.IPAddr{IP: to.AsSlice()}
	if p.datagram {
		dst = &net.UDPAddr{IP: to.AsSlice()}
	}
	if _, err := p.conn.WriteTo(b, dst); err != nil {
		return fmt.Errorf("send to %s: %w", to, err)
	}
	return nil
}

// request builds an echo request whose payload is the token, how it was sent,
// and when (relative to start). Hosts echo the payload back unchanged.
func (p *prober) request(v via, seq int, at time.Duration) ([]byte, error) {
	data := append(slices.Clone(p.token), byte(v))
	data = binary.BigEndian.AppendUint64(data, uint64(at))
	return (&icmp.Message{
		Type: ipv4.ICMPTypeEcho,
		Body: &icmp.Echo{ID: os.Getpid() & 0xffff, Seq: seq, Data: data},
	}).Marshal(nil)
}

type reply struct {
	via via
	seq int
	at  time.Duration // when the request was sent
}

// parse returns the reply in b if it answers one of our requests.
func (p *prober) parse(b []byte) (reply, bool) {
	msg, err := icmp.ParseMessage(protocolICMP, b)
	if err != nil || msg.Type != ipv4.ICMPTypeEchoReply {
		return reply{}, false
	}
	echo, ok := msg.Body.(*icmp.Echo)
	if !ok {
		return reply{}, false
	}
	data, ok := bytes.CutPrefix(echo.Data, p.token)
	if !ok || len(data) != 9 || via(data[0]) > viaUnicast {
		return reply{}, false
	}
	return reply{via(data[0]), echo.Seq, time.Duration(binary.BigEndian.Uint64(data[1:]))}, true
}

// collect records replies until cfg.wait has elapsed.
func (p *prober) collect(cfg config, hosts map[netip.Addr]*host) error {
	if err := p.conn.SetReadDeadline(time.Now().Add(cfg.wait)); err != nil {
		return err
	}
	buf := make([]byte, 1500)
	for {
		n, peer, err := p.conn.ReadFrom(buf)
		now := time.Since(p.start)
		if errors.Is(err, os.ErrDeadlineExceeded) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("receive: %w", err)
		}
		r, ok := p.parse(buf[:n])
		if !ok || r.seq >= cfg.count {
			continue
		}
		addr, ok := addrOf(peer)
		if !ok {
			continue
		}
		h := hostAt(hosts, addr)
		if rtt := now - r.at; len(h.seqs) == 0 || rtt < h.minRTT {
			h.minRTT = rtt
		}
		h.seqs[r.seq] = true
		h.via[r.via] = true
	}
}

func addrOf(a net.Addr) (netip.Addr, bool) {
	var ip net.IP
	switch a := a.(type) {
	case *net.UDPAddr:
		ip = a.IP
	case *net.IPAddr:
		ip = a.IP
	}
	addr, ok := netip.AddrFromSlice(ip)
	return addr.Unmap(), ok
}
