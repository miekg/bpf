# xdpdns

An authoritative DNS server that answers from the kernel: every query that comes in over UDP gets its reply
from an XDP program, before the packet reaches the network stack. Userland reads the zones, fills the maps the
program answers from, and serves TCP.

```
go generate && go build
sudo ./xdpdns -i eth0 example.org.zone
```

## How it works

Userland knows DNS; the kernel knows where to look.

- **Userland** (`zone.go`, on [miekg/dns](https://github.com/miekg/dns)) reads the zone files and has one
  function, `reply`, that answers a query. At startup `kernel.go` calls it for everything that can be worked out
  in advance and stores the packed replies in two maps.
- **The kernel** (`probe.go`, an XDP program) parses the question of each query, finds the reply in the maps,
  puts it behind the question, and sends the packet back out of the interface it came in on. Finding the UDP
  datagram, copying, checksums and turning the packet round are methods of the packet, `bpf.Packet`.
- **TCP** is served by an ordinary DNS server in the same process (`main.go`), which answers with the same
  `reply` function. A client comes to it when the kernel says a reply is too large for UDP.

The two maps (`types.go`):

| Map       | Key                                          | Holds                                                         |
| --------- | -------------------------------------------- | ------------------------------------------------------------- |
| `answers` | the question: name, type and class           | the reply, for every name and type the zones have records for |
| `nodes`   | a name, backwards, in a longest-prefix trie  | for every name that exists: the reply for a type it does not have, and the reply for names below it that do not exist |

One lookup in the trie finds the closest name that exists, the name asked for or one above it. That is what
DNS calls the closest encloser, and it decides the reply in every case that `answers` does not cover:

| The query is for                                | The kernel sends                                             |
| ----------------------------------------------- | ------------------------------------------------------------ |
| a name and type with records                    | the records, from `answers`                                  |
| a name that exists, a type it has no records of | "no data": no error, with the SOA record                     |
| an alias (CNAME), any type                      | the CNAME, and what it points to if that is in the zone      |
| a name that does not exist                      | "no such name" (NXDOMAIN), with the SOA record               |
| a name that does not exist, under a wildcard    | the wildcard's records, with the name asked for as owner     |
| a name at or below a delegation                 | a referral: the name servers, with their addresses           |
| a name outside the zones, or another class      | "refused"                                                    |
| a reply that does not fit in what the client takes | "truncated", empty: the client asks again over TCP        |
| another operation (NOTIFY, UPDATE)              | "not implemented"                                            |
| a query with records in it, or a bad EDNS version | "format error", BADVERS                                    |
| something without one question to read          | nothing: it is dropped                                       |

Nothing addressed to the server's UDP port is passed up. The program counts what it did with each query, and
`xdpdns` prints the counters when they change:

```
kernel: 5206066 with records, 12 without, 3 no such name, 0 by wildcard, 0 refused, 41 truncated, 0 errors, 0 dropped; userland: 41
```

`userland` should stay close to `truncated`. If `truncated` is a large part of the total, the zone has record
sets that are too large for the clients asking: see below.

## What it does of DNS

- UDP over IPv4 and IPv6 in the kernel; TCP in userland.
- EDNS (RFC 6891): a query with an OPT record gets one back, the "DNSSEC OK" flag is copied, the client's
  buffer size is respected. Options, cookies for one, are ignored. Another version of EDNS gets BADVERS.
- A reply goes out over UDP if it fits in what the client takes: 512 bytes without EDNS, and with EDNS what
  the client says, up to 1232. Otherwise the client gets an empty reply with the "truncated" flag, and asks
  again over TCP.
- The question comes back as it was asked, capitals and all, so clients that mix the case of names (0x20) work.
- "Recursion desired" is copied; "recursion available" is never set.
- Negative answers carry the SOA record with the TTL that RFC 2308 asks for.
- Empty non-terminals, wildcards (RFC 4592), delegations with glue, CNAMEs followed inside the server's zones,
  and the addresses of name servers, mail servers and SRV targets in the additional section.
- Other opcodes and other classes are answered with the fitting error. A packet with no question, or more than
  one, or a name that cannot be read, is dropped.

## What it does not do

- DNSSEC: zones are served unsigned, and RRSIG, NSEC and friends are just records.
- Zone transfers, NOTIFY, dynamic updates.
- Reloading: the zones are read once, at startup.
- IPv4 options, IPv6 extension headers, fragments, VLAN tags: such packets are passed up, and userland answers
  them over UDP.
- The kernel's tables hold 16384 replies and as many names. A larger zone does not load.
- The kernel writes names out in full where the reply has to do behind any question (wildcards, "no such
  name", referrals), so such a reply can be larger than the same one from userland, and be truncated sooner.
- A name with a byte below 64 inside a label can look, read backwards, like it ends in a name that exists.
  The kernel notices, and sends such a query to TCP.

## Notes on the kernel side

- It needs Linux 6.4 or later: the `range` loops over the name and the packet are compiled to the kernel's number
  iterator (`bpf_iter_num`), which the verifier checks without following every round. Written as loops with
  three clauses, the program is rejected as too large to verify.
- XDP only sees packets that arrive on the interface. Queries from the machine itself to its own address do
  not pass through it, and are answered by userland.
- A reply is longer than its query, and the room for that depends on the network driver. If the packet cannot
  be made longer the client is sent to TCP, and that shows as `truncated`.
- `-addr` sets the address and port for userland; the kernel serves the same port.

## Tests

- `go test` checks the DNS logic (`TestReply`) and, as root, the whole server over UDP and TCP with the program
  attached to the loopback interface (`TestKernel`): a few hundred queries, compared with what `reply` says,
  and the counters, which must show that userland only saw TCP.
- `go test -tags 'bpf native'` compiles the kernel side with the Go compiler and runs it on packets
  (`TestNative`): IPv4 and IPv6, every kind of reply, the checksums, and what gets dropped. It needs no
  privileges, and tells nothing about the kernel's verifier.
