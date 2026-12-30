package main

import (
	"io"
	"net"
	"net/netip"
	"slices"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func TestParseArgs(t *testing.T) {
	cfg, err := parseArgs(nil, io.Discard)
	if err != nil || cfg.group.String() != defaultGroup || cfg.count != 3 {
		t.Fatalf("defaults: got %+v, %v", cfg, err)
	}
	for _, args := range [][]string{
		{"-c", "0"}, {"-c", "101"}, {"-W", "0s"}, {"-W", "2m"},
		{"192.0.2.1"}, {"ff02::1"}, {"example.com"},
		{"224.0.0.1", "224.0.0.2"}, {"-i", "no-such-if"},
	} {
		if _, err := parseArgs(args, io.Discard); err == nil {
			t.Errorf("parseArgs(%q): want error", args)
		}
	}
}

func TestProberParse(t *testing.T) {
	p := prober{token: []byte("0123456789abcdef")}
	other := prober{token: []byte("fedcba9876543210")}
	packet := func(p prober, typ byte) []byte {
		b, err := p.request(viaUnicast, 2, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		b[0] = typ // the checksum is not verified on receipt
		return b
	}
	const echoReply, echoRequest = 0, 8
	want := reply{viaUnicast, 2, time.Second}
	if got, ok := p.parse(packet(p, echoReply)); !ok || got != want {
		t.Errorf("own reply: got %+v, %v", got, ok)
	}
	for name, b := range map[string][]byte{
		"own request":   packet(p, echoRequest),
		"foreign reply": packet(other, echoReply),
		"cut payload":   packet(p, echoReply)[:26],
		"truncated":     {0},
	} {
		if _, ok := p.parse(b); ok {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestTargets(t *testing.T) {
	for prefix, want := range map[string]int{
		"192.0.2.10/24": 253, "192.0.2.1/30": 1, "192.0.2.0/31": 1, "192.0.2.1/32": 0,
	} {
		s := subnet{prefix: netip.MustParsePrefix(prefix)}
		got := s.targets()
		if len(got) != want || slices.Contains(got, s.prefix.Addr()) {
			t.Errorf("%s: got %d targets, want %d", prefix, len(got), want)
		}
	}
}

func TestCheckSubnet(t *testing.T) {
	eth := &net.Interface{Name: "eth0", HardwareAddr: net.HardwareAddr{2, 0, 0, 0, 0, 1}}
	if _, err := checkSubnet(subnet{eth, netip.MustParsePrefix("10.0.0.1/22")}); err != nil {
		t.Error(err)
	}
	if _, err := checkSubnet(subnet{eth, netip.MustParsePrefix("172.17.0.1/16")}); err == nil {
		t.Error("/16: want error")
	}
	if _, err := checkSubnet(subnet{&net.Interface{Name: "tun0"}, netip.MustParsePrefix("10.0.0.1/24")}); err == nil {
		t.Error("no hardware address: want error")
	}
}

func TestARP(t *testing.T) {
	us := subnet{&net.Interface{HardwareAddr: net.HardwareAddr{2, 0, 0, 0, 0, 1}}, netip.MustParsePrefix("192.0.2.1/24")}
	peer := subnet{&net.Interface{HardwareAddr: net.HardwareAddr{2, 0, 0, 0, 0, 2}}, netip.MustParsePrefix("192.0.2.2/24")}

	// A reply is a request from the peer to us with the opcode and our MAC set.
	b := arpRequestPacket(peer, us.prefix.Addr())
	if _, ok := parseARPReply(b, us); ok {
		t.Error("request accepted as reply")
	}
	b[7] = arpReply
	if _, ok := parseARPReply(b, us); ok {
		t.Error("reply to another MAC accepted")
	}
	copy(b[18:], us.ifi.HardwareAddr)
	if a, ok := parseARPReply(b, us); !ok || a != peer.prefix.Addr() {
		t.Errorf("reply: got %s, %v", a, ok)
	}
	if _, ok := parseARPReply(b[:arpLen-1], us); ok {
		t.Error("truncated reply accepted")
	}
}

func TestPTRAnswer(t *testing.T) {
	a := netip.MustParseAddr("192.0.2.10")
	reply := func(owner, target string) []byte {
		msg := dnsmessage.Message{
			Header: dnsmessage.Header{Response: true},
			Answers: []dnsmessage.Resource{{
				Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName(owner), Class: dnsmessage.ClassINET},
				Body:   &dnsmessage.PTRResource{PTR: dnsmessage.MustNewName(target)},
			}},
		}
		b, err := msg.Pack()
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	query, err := ptrQuery(a)
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name string
		b    []byte
		want string
	}{
		{"match", reply("10.2.0.192.in-addr.arpa.", "printer.local."), "printer.local"},
		{"other address", reply("11.2.0.192.in-addr.arpa.", "printer.local."), ""},
		{"escape sequence", reply("10.2.0.192.in-addr.arpa.", "a\x1b[31mb.local."), "a[31mb.local"},
		{"query", query, ""},
		{"garbage", []byte("x"), ""},
	} {
		if got := ptrAnswer(tt.b, a); got != tt.want {
			t.Errorf("%s: got %q, want %q", tt.name, got, tt.want)
		}
	}
}
