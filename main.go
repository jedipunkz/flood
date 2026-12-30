// Command flood pings a multicast group and lists the hosts that reply.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"slices"
	"text/tabwriter"
	"time"
)

const (
	defaultGroup = "224.0.0.1" // all hosts on the local segment
	maxCount     = 100
	maxWait      = time.Minute
)

type config struct {
	group   netip.Addr
	ifi     *net.Interface // nil: let the routing table decide
	count   int
	wait    time.Duration
	numeric bool
	all     bool // also ping each host that answered the ARP scan
}

func main() {
	cfg, err := parseArgs(os.Args[1:], os.Stderr)
	if errors.Is(err, flag.ErrHelp) {
		return
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "flood:", err)
		os.Exit(2)
	}
	found, err := run(cfg, os.Stdout, os.Stderr)
	if err != nil {
		fmt.Fprintln(os.Stderr, "flood:", err)
		os.Exit(2)
	}
	if found == 0 {
		os.Exit(1) // same convention as ping: no reply
	}
}

func parseArgs(args []string, stderr io.Writer) (config, error) {
	var cfg config
	fs := flag.NewFlagSet("flood", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprintf(stderr, "Usage: flood [flags] [multicast-group]\n\nPing a multicast group (default %s), ARP scan the local subnet (Linux only),\nand list the hosts that reply.\n\n", defaultGroup)
		fs.PrintDefaults()
	}
	fs.IntVar(&cfg.count, "c", 3, "number of echo requests to send")
	fs.DurationVar(&cfg.wait, "W", time.Second, "time to wait for replies after each request")
	fs.BoolVar(&cfg.numeric, "n", false, "do not resolve host names")
	fs.BoolVar(&cfg.all, "a", false, "also ping each host found by the ARP scan individually (Linux only)")
	ifName := fs.String("i", "", "network `interface` to send from (default: chosen by the routing table)")
	if err := fs.Parse(args); err != nil {
		return cfg, err
	}

	if cfg.count < 1 || cfg.count > maxCount {
		return cfg, fmt.Errorf("-c must be between 1 and %d", maxCount)
	}
	if cfg.wait <= 0 || cfg.wait > maxWait {
		return cfg, fmt.Errorf("-W must be greater than 0 and at most %s", maxWait)
	}
	if fs.NArg() > 1 {
		return cfg, errors.New("too many arguments (flags must come before the group)")
	}
	group := defaultGroup
	if fs.NArg() == 1 {
		group = fs.Arg(0)
	}
	addr, err := netip.ParseAddr(group)
	if err != nil || !addr.Is4() || !addr.IsMulticast() {
		return cfg, fmt.Errorf("%q is not an IPv4 multicast address", group)
	}
	cfg.group = addr
	if *ifName != "" {
		if cfg.ifi, err = net.InterfaceByName(*ifName); err != nil {
			return cfg, fmt.Errorf("interface %q: %w", *ifName, err)
		}
	}
	return cfg, nil
}

func run(cfg config, stdout, stderr io.Writer) (int, error) {
	fmt.Fprintf(stderr, "FLOOD %s: %d requests, waiting %s after each\n", cfg.group, cfg.count, cfg.wait)
	hosts := map[netip.Addr]*host{}
	neighbors, err := scanSubnet(cfg, stderr)
	if err != nil {
		if cfg.all {
			return 0, err // -a cannot do what was asked without the scan
		}
		fmt.Fprintln(stderr, "flood: ARP scan skipped:", err)
	}
	for _, a := range neighbors {
		hostAt(hosts, a).via[viaARP] = true
	}
	var pingTargets []netip.Addr
	if cfg.all {
		pingTargets = neighbors
	}
	if err := probe(cfg, pingTargets, hosts, stderr); err != nil {
		return 0, err
	}
	addrs := make([]netip.Addr, 0, len(hosts))
	for a := range hosts {
		addrs = append(addrs, a)
	}
	slices.SortFunc(addrs, netip.Addr.Compare)

	names := map[netip.Addr]string{}
	if !cfg.numeric && len(addrs) > 0 {
		if names, err = resolve(addrs, cfg.ifi); err != nil {
			// Names are best effort; the host list is still valid.
			fmt.Fprintln(stderr, "flood: name lookup:", err)
		}
	}
	if len(addrs) > 0 {
		if err := printTable(stdout, addrs, hosts, names, cfg.count); err != nil {
			return 0, err
		}
	}
	fmt.Fprintf(stderr, "%d hosts found\n", len(addrs))
	return len(addrs), nil
}

func scanSubnet(cfg config, stderr io.Writer) ([]netip.Addr, error) {
	s, err := localSubnet(cfg)
	if err != nil {
		return nil, err
	}
	fmt.Fprintf(stderr, "ARP scan of %s on %s\n", s.prefix.Masked(), s.ifi.Name)
	return arpScan(s, cfg.count, cfg.wait)
}

func printTable(w io.Writer, addrs []netip.Addr, hosts map[netip.Addr]*host, names map[netip.Addr]string, count int) error {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "ADDRESS\tNAME\tMIN RTT\tREPLIES\tFOUND BY")
	for _, a := range addrs {
		name := names[a]
		if name == "" {
			name = "-"
		}
		h := hosts[a]
		rtt := "-" // answered ARP but no ping
		if len(h.seqs) > 0 {
			rtt = fmt.Sprintf("%.1f ms", float64(h.minRTT.Microseconds())/1000)
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%d/%d\t%s\n", a, name, rtt, len(h.seqs), count, h.foundBy())
	}
	return tw.Flush()
}
