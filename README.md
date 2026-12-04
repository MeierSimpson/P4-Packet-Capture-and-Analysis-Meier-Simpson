# Project X

- Name: Meier Simpson
- Email: meiersimpson@u.boisestate.edu
- Class: CS425-001

## Known Bugs or Issues

TODO: Are there any known issues?

## Experience

TODO: Describe your experience with the project (struggles, breakthroughs, etc.).

## Wireshark


| Protocol | Endpoint A | Endpoint B | My Packets | Wireshark Packets | My Bytes | Wireshark Bytes |
| --- | --- | --- | ---: | ---: | ---: | ---: |
| UDP | 0.0.0.0:68 | 255.255.255.255:67 | 2 | 2 | 684 | 684 bytes |
| UDP | 68.85.2.1:67 | 255.255.255.255:68 | 2 | 2 | 684 | 684 bytes |
| UDP | 68.85.2.101:51334 | 68.87.71.226:53 | 2 | 2 | 164 | 164 bytes |
| TCP | 68.85.2.101:49152 | 64.233.169.105:80 | 13 | 13 | 4403 | 4 kB (4403 bytes) |
| UDP | 68.85.2.101:41337 | 64.233.169.105:33434 | 1 | 1 | 82 | 82 bytes |

Questions:
- 1. See above.
- 2. I did not have any diagreements between my program and wireshark. I looked manually and also used an LLM to compare the data. When I analyzed the differences I did so for each type of pcap file and I compared against the requirements, what's missing from the requirmenets, and what contradicts the requirements. Nothing contradicts the requirements. However there were a few things that were not specified.
- 3. Short answers to these, using frame numbers from your output: 
- a. In frames 1 and 3, the laptop does not have an IP address yet (it doesn't finish getting 68.85.2.101 until frame 4), so it puts 0.0.0.0 as the source IP. It also doesn't know the DHCP server's IP address yet, so it uses 255.255.255.255 to broadcast to any DHCP server on the local network.
- b. A 14-byte Ethernet header plus a 28-byte ARP packet is 42 bytes. Because the capture was taken on the laptop, frame 6 (the request the laptop sent) was captured before the network card added padding, so it stays 42 bytes. Frame 7 (the reply the laptop received) came in off the wire already padded with zeros to the 60-byte Ethernet minimum.
- c. Frame 15 has a bad checksum (cksum=bad), so the laptop dropped it instead of acknowledging it. When frame 16 arrived next, the laptop noticed the missing data and sent a duplicate ACK in frame 17 (ack=2215467234, repeating the ack from frame 12). The server retransmitted the missing segment in frame 18 (cksum=ok), and the laptop acknowledged all of the data through frame 16 in frame 19 (ack=2215469350).
- d. Frame 24 is an ICMP Time-to-Live Exceeded message (proto=1) sent by the router (68.85.2.1). The laptop caused it in frame 23 by sending a traceroute UDP probe with a TTL of 1. When the router decremented the TTL to 0, it dropped the packet and sent frame 24 back to tell the laptop it ran out of hops.
