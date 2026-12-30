# flood

Ping a multicast group and list the hosts that reply, with their names.

flood also ARP scans the local subnet, because many hosts (Linux by default)
ignore multicast pings.

```console
$ sudo ./flood
FLOOD 224.0.0.1: 3 requests, waiting 1s after each
ARP scan of 192.0.2.0/24 on eth0
ADDRESS     NAME           MIN RTT  REPLIES  FOUND BY
192.0.2.10  printer.local  12.3 ms  3/3      multicast,arp
192.0.2.20  -              -        0/3      arp
2 hosts found
```

## Install

Requires Go 1.27.1 or later.

```sh
git clone https://github.com/jedipunkz/flood.git
cd flood
go build -o flood .
```

flood needs raw sockets. Run it with `sudo`, or grant the capability once per
build (Linux):

```sh
sudo setcap cap_net_raw+ep ./flood
```

## Usage

```
flood [flags] [multicast-group]
```

The group must be an IPv4 multicast address. The default is `224.0.0.1`, all
hosts on the local segment. Flags must come before the group.

| Flag | Description | Default |
|---|---|---|
| `-a` | Also ping each host found by the ARP scan individually | off |
| `-c` | Number of echo requests to send (1-100) | `3` |
| `-W` | Time to wait for replies after each request (up to `1m`) | `1s` |
| `-i` | Network interface to send from | chosen by the routing table |
| `-n` | Do not resolve host names | off |

`-c` and `-W` apply to the ARP scan as well.

### Output

- `NAME`: from reverse DNS, then from the host itself over mDNS. `-` if neither
  has one.
- `MIN RTT`: the fastest ping reply. `-` if the host answered only ARP.
- `REPLIES`: how many of the requests were answered.
- `FOUND BY`: `multicast`, `unicast` (individual ping, with `-a`) or `arp`.

The table goes to stdout, everything else to stderr.

Exit status: `0` if any host was found, `1` if none, `2` on error.

## Limitations

- IPv4 only.
- The ARP scan works only on Linux, on Ethernet or Wi-Fi interfaces, and on
  subnets of /22 or smaller. Elsewhere flood prints a warning and continues with
  multicast only; with `-a` it exits with an error.
- ARP finds every host on the subnet, including ones outside the multicast group
  you specify. Check `FOUND BY` to tell them apart.
- Sleeping devices may not answer. More attempts help, for example `-c 10`.

Only scan networks you are allowed to scan.
