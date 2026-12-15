# xdpdns

An authoritative DNS server that answers from the kernel.

```
go generate && go build
sudo ./xdpdns -i eth0 example.org.zone
```

## How it works

Userland knows DNS; the kernel knows where to look.

- **Userland** (`zone.go`, on [miekg/dns](https://codeberg.org/miekg/dns)) reads the zone files and has one
  function, `reply`, that answers a query. At startup `kernel.go` calls it for everything that can be worked out
  in advance and stores the packed replies in two maps.
- **The kernel** (`probe.go`, an XDP program) parses the question of each query, finds the reply in the maps,
  puts it behind the question, and sends the packet back out of the interface it came in on.
- **What the kernel passes on** goes to an ordinary DNS server in the same process (`main.go`), which answers
  with the same `reply` function.

The two maps (`types.go`):

| Map       | Key                                         | Holds                                                                                                                 |
| --------- | ------------------------------------------- | --------------------------------------------------------------------------------------------------------------------- |
| `answers` | the question: name, type and class          | the reply, for every name and type the zones have records for                                                         |
| `nodes`   | a name, backwards, in a longest-prefix trie | for every name that exists: the reply for a type it does not have, and the reply for names below it that do not exist |

One lookup in the trie finds the closest name that exists, the name asked for or one above it. That is what
DNS calls the closest encloser, and it decides the reply in every case that `answers` does not cover:

| The query is for                                | The kernel sends                                         |
| ----------------------------------------------- | -------------------------------------------------------- |
| a name and type with records                    | the records, from `answers`                              |
| a name that exists, a type it has no records of | "no data": no error, with the SOA record                 |
| an alias (CNAME), any type                      | the CNAME, and what it points to if that is in the zone  |
| a name that does not exist                      | "no such name" (NXDOMAIN), with the SOA record           |
| a name that does not exist, under a wildcard    | the wildcard's records, with the name asked for as owner |
| a name at or below a delegation                 | a referral: the name servers, with their addresses       |
| a name outside the zones                        | nothing: userland answers "refused"                      |

## What it does of DNS

- UDP over IPv4 and IPv6 in the kernel; TCP in userland.
- EDNS (RFC 6891): a query with an OPT record gets one back, the "DNSSEC OK" flag is copied, the client's
  buffer size is respected. Options, cookies for one, are ignored. Another version of EDNS gets BADVERS, from
  userland.
- Replies that do not fit (512 bytes without EDNS) are left to userland, which sets the "truncated" flag; the
  client then asks again over TCP.
- The question comes back as it was asked, capitals and all, so clients that mix the case of names (0x20) work.
- "Recursion desired" is copied; "recursion available" is never set.
- Negative answers carry the SOA record with the TTL that RFC 2308 asks for.
- Empty non-terminals, wildcards (RFC 4592), delegations with glue, CNAMEs followed inside the server's zones,
  and the addresses of name servers, mail servers and SRV targets in the additional section.
- Other opcodes, other classes, more than one question: answered by userland, with the fitting error.

## What it does not do

- DNSSEC: zones are served unsigned, and RRSIG, NSEC and friends are just records.
- Zone transfers, NOTIFY, dynamic updates.
- Reloading: the zones are read once, at startup.
- IPv4 options, IPv6 extension headers, fragments, VLAN tags: such packets go to userland.
- The kernel's tables hold 16384 replies and as many names, and a reply the kernel sends is at most 512 bytes.
  A larger zone does not load.

## Notes on the kernel side

- It needs Linux 6.4 or later: the loops over the name and the packet use the kernel's number iterator
  (`bpf_iter_num`), which the verifier checks without following every round. Written as ordinary loops, the
  program is rejected as too large to verify.
- XDP only sees packets that arrive on the interface. Queries from the machine itself to its own address do
  not pass through it, and are answered by userland.
- `-addr` sets the address and port for userland; the kernel serves the same port.

## Tests

`go test` checks the DNS logic (`TestReply`), that the tables give the same replies as `reply` for a few
hundred queries (`TestTables`), and, as root, the same over UDP with the program attached to the loopback
interface (`TestKernel`). `TestDNS` in the compiler's tests covers the packet handling for IPv4 and IPv6.
