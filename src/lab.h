#ifndef LAB_H
#define LAB_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#ifdef __cplusplus
extern "C" {
#endif

#define PCAP_HEADER_SIZE 24
#define PCAP_RECORD_HEADER_SIZE 16
#define FLOW_MAX 256

typedef enum {
    PCAP_OK = 0,
    PCAP_ERROR_SHORT_HEADER,
    PCAP_ERROR_BAD_MAGIC,
    PCAP_ERROR_PCAPNG,
    PCAP_ERROR_BAD_VERSION,
    PCAP_ERROR_BAD_LINKTYPE,
    PCAP_ERROR_SHORT_RECORD_HEADER,
    PCAP_ERROR_SHORT_RECORD_DATA,
    PCAP_ERROR_CAPTURE_TOO_LONG
} PcapStatus;

typedef enum {
    PARSE_OK = 0,
    PARSE_MALFORMED
} ParseStatus;

typedef struct {
    const uint8_t *data;
    size_t length;
    size_t position;
    int little_endian;
    uint32_t snaplen;
} PcapReader;

typedef struct {
    uint32_t timestamp_sec;
    uint32_t timestamp_usec;
    uint32_t captured_length;
    uint32_t original_length;
    const uint8_t *frame;
} PcapRecord;

typedef struct {
    uint16_t ether_type;
    uint8_t destination[6];
    uint8_t source[6];
} EthernetHeader;

typedef struct {
    uint16_t hardware_type;
    uint16_t protocol_type;
    uint8_t hardware_length;
    uint8_t protocol_length;
    uint16_t operation;
    uint8_t sender_mac[6];
    uint32_t sender_ip;
    uint8_t target_mac[6];
    uint32_t target_ip;
} ArpHeader;

typedef struct {
    uint8_t ihl;
    uint8_t protocol;
    uint16_t total_length;
    uint16_t identification;
    uint16_t flags_fragment;
    uint8_t ttl;
    uint16_t header_checksum;
    uint32_t source_ip;
    uint32_t destination_ip;
} IPv4Header;

typedef struct {
    uint16_t source_port;
    uint16_t destination_port;
    uint32_t sequence;
    uint32_t acknowledgment;
    uint8_t data_offset;
    uint8_t flags;
    uint16_t window;
    uint16_t checksum;
    uint16_t urgent;
} TCPHeader;

typedef struct {
    uint16_t source_port;
    uint16_t destination_port;
    uint16_t length;
    uint16_t checksum;
} UDPHeader;

typedef struct {
    uint32_t address_a;
    uint16_t port_a;
    uint32_t address_b;
    uint16_t port_b;
    uint8_t protocol;
    uint32_t packets;
    uint64_t bytes;
} Flow;

typedef struct {
    Flow flows[FLOW_MAX];
    size_t count;
} FlowTable;

PcapStatus pcap_reader_init(PcapReader *reader, const uint8_t *data, size_t length);
PcapStatus pcap_reader_next(PcapReader *reader, PcapRecord *record);
PcapStatus pcap_next_record(PcapReader *reader, PcapRecord *record);
uint32_t pcap_read_u32(const uint8_t *data, int little_endian);
uint16_t pcap_read_u16(const uint8_t *data, int little_endian);

ParseStatus parse_ethernet(const uint8_t *data, size_t length, EthernetHeader *header);
ParseStatus parse_arp(const uint8_t *data, size_t length, ArpHeader *header);
ParseStatus parse_ipv4(const uint8_t *data, size_t length, IPv4Header *header);
ParseStatus parse_tcp(const uint8_t *data, size_t length, TCPHeader *header);
ParseStatus parse_udp(const uint8_t *data, size_t length, UDPHeader *header);

uint16_t internet_checksum(const uint8_t *data, size_t length);
uint16_t transport_checksum(const uint32_t source_ip, const uint32_t destination_ip,
                            uint8_t protocol, const uint8_t *segment, size_t length);
void format_mac(const uint8_t mac[6], char *output, size_t output_size);
void format_ipv4(uint32_t address, char *output, size_t output_size);
void format_tcp_flags(uint8_t flags, char *output, size_t output_size);

void decode_frame(const uint8_t *frame, size_t captured_length, uint32_t original_length,
                  FILE *output);
PcapStatus report_capture(const uint8_t *data, size_t length, FILE *output, int summary_only);
void flow_table_init(FlowTable *table);
void flow_table_add(FlowTable *table, uint32_t address_a, uint16_t port_a,
                    uint32_t address_b, uint16_t port_b, uint8_t protocol,
                    uint32_t original_length);

char *get_greeting(const char *restrict name);

#ifdef __cplusplus
}
#endif

#endif
