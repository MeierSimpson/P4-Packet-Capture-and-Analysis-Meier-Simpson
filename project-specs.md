Programming Assignment 4: Packet Capture Parser

You have spent the semester reading about headers. You have now reached the point where you parse real ones.

Given a packet capture, your program walks each frame down the protocol stack:

Ethernet → ARP or IPv4 → TCP or UDP

It then reports what it finds.

The main capture is the "day in the life of a web request" from Section 6.7 of the textbook, using the book's own IP addresses. A laptop joins the network with DHCP, ARPs for its gateway, looks up www.google.com, and fetches a page over HTTP. This time, you will extract the information directly from the bytes.

Then, open the same capture in Wireshark and check your numbers against it. Any disagreement is a bug in your parser, and finding it is the point of the assignment.

Fork the starter repository using the Use this template button and name your copy:

cs425-p4

Warning

Your code must compile on both GitHub Codespaces and Onyx. If it compiles on only one of them, you will receive a zero, even if it works on the other.

Learning Outcomes
5.2 Trace an end-to-end request through ARP, DHCP, switching, and routing.
1.1 Explain encapsulation and how a message is transformed as it moves down and up the protocol stack.
7.2 Produce code free of memory leaks and out-of-bounds accesses.
Background
The Captures

Download p4-captures.zip and unzip it in the root of your repository.

It contains five captures and one expected output file:

File	Description
day-in-the-life.pcap	24 frames: DHCP, an IPv6 frame, ARP, DNS, an HTTP fetch with one corrupted segment and its retransmission, and one traceroute probe with the router's ICMP Time Exceeded reply.
day-in-the-life-be.pcap	The same 24 frames, written by a big-endian machine.
snaplen.pcap	The same 24 frames, captured with a snaplen of 96, so long frames were cut short.
truncated.pcap	day-in-the-life.pcap with the file cut off in the middle of frame 13.
malformed.pcap	23 frames, most of them broken in one specific way.
malformed.txt	What your program must print for malformed.pcap.

The capture was taken on the laptop. That matters in one place: frames the laptop receives arrive padded to the 60-byte Ethernet minimum, and frames it sends are captured before the network card pads them.

The PCAP Format

A pcap file is a 24-byte file header followed by one record per captured frame. Every record has a 16-byte record header followed by the frame's bytes.

File Header
Offset	Size	Field
0	4	Magic number, 0xa1b2c3d4
4	2	Major version, 2
6	2	Minor version, 4
8	4	Time zone offset, always 0
12	4	Timestamp accuracy, always 0
16	4	Snaplen, the most bytes kept of any one frame
20	4	Link type, 1 for Ethernet
Record Header
Offset	Size	Field
0	4	Timestamp, seconds since the epoch
4	4	Timestamp, microseconds
8	4	Captured length, the number of frame bytes that follow
12	4	Original length, the frame's length on the wire

The pcap headers are in the byte order of the machine that wrote the file, and the magic number is how you tell.

Read the first four bytes as little-endian:

If you get 0xa1b2c3d4, the file is little-endian.
Read them as big-endian. If you get 0xa1b2c3d4, the file is big-endian.
Anything else is not a pcap file.

The frames themselves are always in network order (big-endian), whoever wrote the file.

Important: Do not read the pcap headers by casting a pointer to a struct, and do not use ntohs() on them.

Build every value a byte at a time with shifts. That way, byte order is a decision you make and not an accident of the machine you happen to be on. You also avoid reading unaligned fields.

The captured length is less than the original length when the capture was taken with a small snaplen (tcpdump -s 96). That frame is not broken; the capture just did not keep all of it.

Your program decodes the headers it has and does not pretend to have the rest.

Tip

Wireshark saves in pcapng by default, which is a different format. If you save a capture to test with, pick Wireshark/tcpdump/... - pcap in the Save As dialog.

A pcapng file starts with the bytes 0a 0d 0d 0a.

Task 1 - Complete the Program

Your program is built as:

bash
./build/release/myapp


It must accept this command line:

text
Usage: myapp [-s] <capture>

  -s         print only the flow summary
  <capture>  a pcap file of Ethernet frames


Use getopt() for parsing.

The output format below is fixed because your program is graded by running it on the captures and comparing what it prints against the expected output, character for character.

Match it exactly.

One Line Per Frame

For every frame, print:

The frame number, starting at 1.
The time in seconds since the first frame, with exactly six decimal places.
A description of the frame.

Example:

text
7 0.021101 ARP reply 68.85.2.1 is-at 00:22:5f:4d:5e:6f


The description is one of these:

text
ARP request who-has <target IP> tell <sender IP>
ARP reply <sender IP> is-at <sender MAC>
ARP op=<opcode>
TCP <src IP>:<src port> > <dst IP>:<dst port> [<flags>] seq=<n> ack=<n> win=<n> len=<n> cksum=<status>
UDP <src IP>:<src port> > <dst IP>:<dst port> len=<n> cksum=<status>
IPv4 <src IP> > <dst IP> proto=<n>
IPv4 <src IP> > <dst IP> proto=<n> fragment
IPv4 <src IP> > <dst IP> proto=<n> bad-header-cksum
Ethernet type=0x<4 lowercase hex digits>
malformed Ethernet
malformed ARP
malformed IPv4
malformed TCP
malformed UDP


Here is a stretch of the HTTP exchange from day-in-the-life.pcap so you can see the formatting:

text
10 0.040210 TCP 68.85.2.101:49152 > 64.233.169.105:80 [S] seq=3127851020 ack=0 win=64240 len=0 cksum=ok
11 0.068433 TCP 64.233.169.105:80 > 68.85.2.101:49152 [S.] seq=2215467233 ack=3127851021 win=1050 len=0 cksum=ok
12 0.068512 TCP 68.85.2.101:49152 > 64.233.169.105:80 [.] seq=3127851021 ack=2215467234 win=502 len=0 cksum=ok
13 0.068790 TCP 68.85.2.101:49152 > 64.233.169.105:80 [P.] seq=3127851021 ack=2215467234 win=502 len=77 cksum=ok

Formatting Details
MAC addresses are six lowercase hexadecimal pairs separated by colons.
IP addresses are dotted quads.
Every number is decimal unless the format says otherwise.
seq and ack are the raw 32-bit values from the header, not the relative numbers Wireshark shows by default.
win is the raw window field, unscaled.

TCP flags must be printed as letters in this order:

Flag	Letter	Meaning
FIN	F	Finish
SYN	S	Synchronize
RST	R	Reset
PSH	P	Push
URG	U	Urgent
ECE	E	ECN-Echo
CWR	W	Congestion Window Reduced
ACK	.	Acknowledgment

Print the letters for each flag that is set, in the order shown, followed by a . if ACK is set.

A segment with no flags at all prints none.

Payload Length

len is the number of payload bytes according to the headers.

For TCP:

text
IPv4 total length - IPv4 header length - TCP header length


For UDP:

text
UDP length - 8


Never work it out from the frame length.

A frame padded to 60 bytes does not have 6 bytes of payload.

Checksum Status

The checksum status is one of:

ok: The checksum verifies.
bad: The checksum does not verify.
none: A UDP datagram whose checksum field is zero, meaning the sender did not compute one.
partial: The capture did not keep the whole segment, so you cannot check all the bytes.

For TCP and UDP, verify the checksum over the pseudo header and the entire segment.

What Counts as Malformed

A frame is never a reason to stop.

A frame that is broken gets a malformed line, and your program moves on to the next one.

Check in this order and report the first problem you find.

1. Ethernet
Fewer than 14 bytes: malformed Ethernet.
Otherwise, dispatch on the EtherType:
0x0806: ARP.
0x0800: IPv4.
Anything else: Ethernet type=0x....
2. ARP

Malformed if:

Fewer than 28 bytes.
Not IPv4 over Ethernet:
Hardware type 1.
Protocol type 0x0800.
Hardware address length 6.
Protocol address length 4.
3. IPv4

Malformed if:

Fewer than 20 bytes.
Version is not 4.
IHL is under 5.
IHL runs past the captured bytes.
Total length is shorter than the header.
Total length is longer than the captured bytes, unless the frame was cut short by the snaplen (captured length less than original length).
4. IPv4 Header Checksum

If the checksum does not verify:

Print the bad-header-cksum line.
Do not decode anything further.
5. Fragments

If the More Fragments flag is set or the fragment offset is not zero, print the fragment line.

Only the first fragment has a transport header, and reassembly is not part of this project.

6. Protocol
6: TCP.
17: UDP.
Anything else: Print an IPv4 proto= line.

The transport header starts IHL × 4 bytes into the datagram, not byte 20.

7. TCP

Malformed if:

Fewer than 20 bytes captured.
Data offset is under 5.
Header runs past the captured bytes.
8. UDP

Malformed if:

Fewer than 8 bytes captured.
UDP length is under 8.
UDP length is longer than the IPv4 payload.

Bytes past the end of the IPv4 total length are Ethernet padding. Ignore them.

The Flow Summary

After the last frame, print a blank line, then one line for each TCP or UDP flow, in the order the flows were first seen.

Example:

text
TCP 68.85.2.101:49152 <> 64.233.169.105:80 packets=13 bytes=4403


A flow is the conversation between two endpoints over one protocol, in both directions.

For example:

text
A:x > B:y
B:y > A:x


These are the same flow.

Side A is the source of the first packet of the flow you saw.

packets counts every frame that got a TCP or UDP line, including ones with a bad or partial checksum.
bytes is the sum of their original lengths.

Those are the numbers Wireshark's Conversations window shows, which is what makes Task 4 possible.

With -s, print only the flow lines:

No frame lines.
No blank line.
Exit Status
Exit status	Meaning
0	The whole capture was read successfully.
1	The command line is wrong.
2	The file cannot be read or is not a well-formed pcap file.

When run with no arguments at all:

Print the usage message.
Exit with status 0.

This is what make leak runs, so it has to be a clean, successful path.

The file is not well formed when:

It is shorter than the 24-byte header.
The magic number is wrong in both byte orders.
The major version is not 2.
The link type is not 1.
A record header or a record's data runs past the end of the file.
A record claims to have captured more bytes than were on the wire.

A pcapng file should get a message that says it is pcapng, because that is the mistake people actually make.

Truncated files are common in real life (the disk filled up, or someone hit Ctrl-C). A parser that trusts the lengths it reads is how a capture file becomes an exploit.

Never read a byte you have not checked is there.

Task 2 - Design for Testability

Every function that parses bytes must take a pointer and a length and must not look past that length.

Split src/lab.h into three layers.

Layer 1: The PCAP Reader

The pcap reader:

Opens a capture that is already in memory.
Hands out one record at a time.
Never touches a file.

This allows a test to give it any bytes it likes, including a file header cut off after 7 bytes.

Layer 2: The Header Parsers

Create one function each for:

Ethernet.
ARP.
IPv4.
TCP.
UDP.

Each parser takes a pointer and a length and fills in a struct, or reports that the header does not fit or is not legal.

Also include:

Internet checksum.
Formatting of addresses.
Formatting of flags.

This layer has no I/O and no allocation.

Layer 3: Decoding and Reporting

This layer contains:

A function that walks one frame down the stack using the parsers.
A flow table.
A function that runs a whole capture and writes the report to a FILE *.
Main Program

main.c:

Reads the file into memory.
Parses the command line.
Calls Layer 3.

That is all it does.

Why This Design Matters

The payoff is that every malformed header in the rubric is a unit test you write with a byte array.

You can also test the report itself by pointing it at a tmpfile() and reading back what it wrote.

Task 3 - Testing

Add Unity tests for every function you declare in src/lab.h.

Run:

bash
make check


Beyond the happy path, make sure you have tests for:

A pcap file in each byte order.
A file cut off inside the file header.
A file cut off inside a record header.
A file cut off inside a record's data.
Each malformed case in Task 1, with one byte array each.
An IPv4 header with options, so the transport header is not at byte 20.
A frame with Ethernet padding.
A frame cut short by the snaplen.
A checksum over an odd number of bytes.
A checksum whose sum carries more than once.
A flow seen in both directions.

Then run your program on all five captures.

malformed.pcap has to match malformed.txt exactly:

bash
./build/release/myapp malformed.pcap | diff - malformed.txt

Task 4 - Cross-Check Against Wireshark

Install Wireshark on your own machine (it is free) and open day-in-the-life.pcap.

Wireshark is a GUI, so this part does not happen in Codespaces or on Onyx.

Download the capture to your laptop.

Compare Flow Statistics

Open:

Statistics → Conversations

Look at the TCP and UDP tabs.

Compare the Packets and Bytes columns against your flow summary.

Validate Checksums

Wireshark does not check TCP and UDP checksums unless you ask it to.

Turn on:

Edit → Preferences → Protocols → TCP → Validate the TCP checksum if possible

On macOS, Preferences is under the Wireshark menu.

Enable the same setting under UDP.

Then find the frame Wireshark flags.

Compare Sequence Numbers

Wireshark shows relative sequence numbers.

Turn off Relative sequence numbers in the same TCP preferences, or look at the Sequence Number (raw) field.

Compare a few frames against your output.

Examine the Snaplen Capture

Open snaplen.pcap and look at what Wireshark says about frame 15.

Document Your Results

Put the results in your README (see Task 7).

If your numbers and Wireshark's disagree:

Fix your parser.
Explain in the README what the bug was.

That paragraph is worth more to me than a table that matched the first time.

Tip

You can capture your own traffic in Codespaces, which runs Linux and gives you sudo:

bash
sudo apt-get update && sudo apt-get install -y tcpdump
sudo tcpdump -i eth0 -w mine.pcap port 80 &
curl -s http://example.com > /dev/null
sudo pkill tcpdump
./build/release/myapp mine.pcap


Expect the segments your machine sent to show cksum=bad.

That is not a bug in your parser.

The network card computes the checksum after the capture has already copied the segment (checksum offload), so the capture sees a placeholder.

It is a good thing to know before you spend an hour chasing it.

Task 5 - Coverage

Run:

bash
make clean
make all
make report


Fix your tests until you have 100% coverage with everything passing.

As in P0, you may only exclude branches originating from system or library calls.

Task 6 - Leak and Crash Check

Run:

bash
make leak
make leak-test


Fix every leak and every crash.

Address Sanitizer reports a read past the end of a buffer as a crash, which is exactly the bug a malformed frame is designed to find.

Task 7 - Replace README.md

Replace README.md following the example provided.

Your Design section should explain the three layers from Task 2.

Add a Wireshark section with the following information.

1. Flow Comparison Table

Include a table with one row per flow.

Show your packet and byte counts next to Wireshark's.

2. Disagreements and Fixes

Document:

Any disagreement you found.
What caused it.
How you fixed it.
3. Short Answer Questions

Answer these questions using frame numbers from your output:

Question 1: Why do the first DHCP messages come from 0.0.0.0 and go to 255.255.255.255?

Question 2: The ARP request is 42 bytes and the reply is 60 bytes. Why?

Question 3: Which frame has a bad checksum, and what did TCP do about it? Name the frames.

Question 4: What is frame 24, and what made the router send it?

Task 8 - Continuous Integration
Push everything to GitHub.
Confirm the CI run is green.
Run the Create Submission Report Via GitHub Action workflow.
Download submission-report.docx once it completes.
Submitting
Download submission-report.docx from GitHub.
Submit it to Canvas.
Check your submission in Canvas so you know it arrived intact.
Rubric
#	Criterion	Points
1	PCAP files read in both byte orders, with truncated and malformed files rejected with exit 2 and no read past the buffer.	15
2	Ethernet decoded and dispatched on EtherType, and ARP requests and replies reported.	10
3	IPv4 decoded, including options, the header checksum, fragments, and the total length rather than the frame length.	15
4	TCP and UDP decoded, flags formatted, and checksums verified over the pseudo header.	20
5	Flow summary correct, with the Wireshark section of the README showing it agrees.	15
6	Parsing separated from file I/O, with every parser bounded by a length.	5
7	Unity tests cover every function in lab.h with 100% coverage.	10
8	No memory leaks or crashes under make leak-test; README.md replaced; CI green on the last push.	10
	Total	100