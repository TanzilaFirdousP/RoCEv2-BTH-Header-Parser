# RoCEv2 BTH Header Parser

A bounds-safe C++17 command-line tool that reads a classic `.pcap` capture and
extracts telemetry fields from the RoCEv2 Base Transport Header (BTH).

## Files

| File | Purpose |
|---|---|
| `bth_parser.hpp` | `RoCEv2Header` struct and the `parse_rocev2` declaration |
| `bth_parser.cpp` | Standalone parser: length checks, filtering, bitwise field extraction |
| `main.cpp` | pcap file reader, per-packet output and summary |
| `rocev2_test.pcap` | Sample capture |

## Build

```
g++ -std=c++17 -Wall -Wextra main.cpp bth_parser.cpp -o bth_parser
```

## Run

```
./bth_parser rocev2_test.pcap
```

## How it works

`parse_rocev2(const uint8_t* frame, size_t len)` returns `std::optional<RoCEv2Header>`.
It checks that enough bytes exist before every read, then keeps only frames that are
IPv4 (EtherType `0x0800`), UDP (protocol 17) and destined for port 4791. The IPv4
header length is read from the IHL field rather than assumed to be 20 bytes. All
multi-byte fields are assembled from individual bytes with shifts, so the result does
not depend on the host's endianness. The 24-bit DestQP and PSN fields are stored in a
`uint32_t`.

`main.cpp` reads the pcap global header (detecting the file's byte order from the
magic number), then loops over each 16-byte record header and its packet bytes.

## Console output on `rocev2_test.pcap`

```
10.0.0.1        -> 10.0.0.2         ECN=no-CE  OpCode=0x0A  P_Key=0xFFFF  DestQP=4660  PSN=256
10.0.0.1        -> 10.0.0.2         ECN=no-CE  OpCode=0x0A  P_Key=0xFFFF  DestQP=4660  PSN=257
10.0.0.1        -> 10.0.0.2         ECN=CE     OpCode=0x0A  P_Key=0xFFFF  DestQP=4660  PSN=261
10.0.0.3        -> 10.0.0.4         ECN=no-CE  OpCode=0x04  P_Key=0x8001  DestQP=11259375  PSN=16777214
10.0.0.3        -> 10.0.0.4         ECN=CE     OpCode=0x04  P_Key=0x8001  DestQP=11259375  PSN=16777215
10.0.0.3        -> 10.0.0.4         ECN=no-CE  OpCode=0x04  P_Key=0x8001  DestQP=11259375  PSN=0
10.0.1.10       -> 10.0.1.11        ECN=no-CE  OpCode=0x0C  P_Key=0xFFFF  DestQP=22136  PSN=16
10.0.1.10       -> 10.0.1.11        ECN=CE     OpCode=0x0C  P_Key=0xFFFF  DestQP=22136  PSN=17
10.0.1.10       -> 10.0.1.11        ECN=no-CE  OpCode=0x0C  P_Key=0xFFFF  DestQP=22136  PSN=18
10.0.0.1        -> 10.0.0.2         ECN=no-CE  OpCode=0x0A  P_Key=0xFFFF  DestQP=4660  PSN=262

Summary
-------
Total frames read     : 15
Valid RoCEv2 packets  : 10
Skipped/malformed     : 5
```

Note the PSN sequence `16777214, 16777215, 0` on the 10.0.0.3 -> 10.0.0.4 flow: the
24-bit PSN wraps back to 0 after 2^24 - 1.

The 5 skipped frames are: UDP to port 53, a 40-byte truncated frame, a TCP segment,
an ARP frame, and a 53-byte frame that is one byte short of the 54-byte minimum.