#include "lab.h"
#include <inttypes.h>
#include <stdlib.h>
#include <string.h>

static uint16_t read_be16(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static uint32_t read_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | p[3];
}

uint16_t pcap_read_u16(const uint8_t *data, int little_endian) {
    return little_endian ? (uint16_t)(data[0] | ((uint16_t)data[1] << 8)) : read_be16(data);
}

uint32_t pcap_read_u32(const uint8_t *data, int little_endian) {
    return little_endian
        ? (uint32_t)(data[0] | ((uint32_t)data[1] << 8) | ((uint32_t)data[2] << 16) | ((uint32_t)data[3] << 24))
        : read_be32(data);
}

PcapStatus pcap_reader_init(PcapReader *reader, const uint8_t *data, size_t length) {
    if (!reader) return PCAP_ERROR_BAD_MAGIC;
    memset(reader, 0, sizeof(*reader));
    reader->data = data;
    reader->length = length;
    reader->position = PCAP_HEADER_SIZE;
    if (!data || length < PCAP_HEADER_SIZE) return PCAP_ERROR_SHORT_HEADER;
    if (data[0] == 0x0a && data[1] == 0x0d && data[2] == 0x0d && data[3] == 0x0a)
        return PCAP_ERROR_PCAPNG;
    if (data[0] == 0xd4 && data[1] == 0xc3 && data[2] == 0xb2 && data[3] == 0xa1)
        reader->little_endian = 1;
    else if (!(data[0] == 0xa1 && data[1] == 0xb2 && data[2] == 0xc3 && data[3] == 0xd4))
        return PCAP_ERROR_BAD_MAGIC;
    if (pcap_read_u16(data + 4, reader->little_endian) != 2)
        return PCAP_ERROR_BAD_VERSION;
    if (pcap_read_u16(data + 6, reader->little_endian) != 4)
        return PCAP_ERROR_BAD_VERSION;
    if (pcap_read_u32(data + 20, reader->little_endian) != 1)
        return PCAP_ERROR_BAD_LINKTYPE;
    reader->snaplen = pcap_read_u32(data + 16, reader->little_endian);
    return PCAP_OK;
}

PcapStatus pcap_reader_next(PcapReader *reader, PcapRecord *record) {
    if (!reader || !record) return PCAP_ERROR_SHORT_RECORD_HEADER;
    if (reader->position == reader->length) return PCAP_ERROR_SHORT_RECORD_HEADER;
    if (reader->length - reader->position < PCAP_RECORD_HEADER_SIZE)
        return PCAP_ERROR_SHORT_RECORD_HEADER;
    const uint8_t *h = reader->data + reader->position;
    record->timestamp_sec = pcap_read_u32(h, reader->little_endian);
    record->timestamp_usec = pcap_read_u32(h + 4, reader->little_endian);
    record->captured_length = pcap_read_u32(h + 8, reader->little_endian);
    record->original_length = pcap_read_u32(h + 12, reader->little_endian);
    if (record->captured_length > record->original_length)
        return PCAP_ERROR_CAPTURE_TOO_LONG;
    reader->position += PCAP_RECORD_HEADER_SIZE;
    if (record->captured_length > reader->length - reader->position)
        return PCAP_ERROR_SHORT_RECORD_DATA;
    record->frame = reader->data + reader->position;
    reader->position += record->captured_length;
    return PCAP_OK;
}

PcapStatus pcap_next_record(PcapReader *reader, PcapRecord *record) {
    return pcap_reader_next(reader, record);
}

ParseStatus parse_ethernet(const uint8_t *data, size_t length, EthernetHeader *header) {
    if (!data || !header || length < 14) return PARSE_MALFORMED;
    memcpy(header->destination, data, 6); memcpy(header->source, data + 6, 6);
    header->ether_type = read_be16(data + 12);
    return PARSE_OK;
}

ParseStatus parse_arp(const uint8_t *data, size_t length, ArpHeader *header) {
    if (!data || !header || length < 28) return PARSE_MALFORMED;
    header->hardware_type = read_be16(data);
    header->protocol_type = read_be16(data + 2);
    header->hardware_length = data[4]; header->protocol_length = data[5];
    if (header->hardware_type != 1 || header->protocol_type != 0x0800 ||
        header->hardware_length != 6 || header->protocol_length != 4)
        return PARSE_MALFORMED;
    header->operation = read_be16(data + 6);
    memcpy(header->sender_mac, data + 8, 6);
    header->sender_ip = read_be32(data + 14); memcpy(header->target_mac, data + 18, 6);
    header->target_ip = read_be32(data + 24);
    return PARSE_OK;
}

ParseStatus parse_ipv4(const uint8_t *data, size_t length, IPv4Header *header) {
    if (!data || !header || length < 20) return PARSE_MALFORMED;
    if ((data[0] >> 4) != 4) return PARSE_MALFORMED;
    header->ihl = data[0] & 0x0f;
    if (header->ihl < 5 || (size_t)header->ihl * 4 > length) return PARSE_MALFORMED;
    header->total_length = read_be16(data + 2);
    if (header->total_length < (uint16_t)(header->ihl * 4)) return PARSE_MALFORMED;
    header->protocol = data[9]; header->identification = read_be16(data + 4);
    header->flags_fragment = read_be16(data + 6); header->ttl = data[8];
    header->header_checksum = read_be16(data + 10);
    header->source_ip = read_be32(data + 12); header->destination_ip = read_be32(data + 16);
    return PARSE_OK;
}

ParseStatus parse_tcp(const uint8_t *data, size_t length, TCPHeader *header) {
    if (!data || !header || length < 20) return PARSE_MALFORMED;
    header->data_offset = data[12] >> 4;
    if (header->data_offset < 5 || (size_t)header->data_offset * 4 > length)
        return PARSE_MALFORMED;
    header->source_port = read_be16(data); header->destination_port = read_be16(data + 2);
    header->sequence = read_be32(data + 4); header->acknowledgment = read_be32(data + 8);
    header->flags = data[13]; header->window = read_be16(data + 14);
    header->checksum = read_be16(data + 16); header->urgent = read_be16(data + 18);
    return PARSE_OK;
}

ParseStatus parse_udp(const uint8_t *data, size_t length, UDPHeader *header) {
    if (!data || !header || length < 8) return PARSE_MALFORMED;
    header->source_port = read_be16(data); header->destination_port = read_be16(data + 2);
    header->length = read_be16(data + 4); header->checksum = read_be16(data + 6);
    if (header->length < 8) return PARSE_MALFORMED;
    return PARSE_OK;
}

uint16_t internet_checksum(const uint8_t *data, size_t length) {
    uint32_t sum = 0;
    size_t i = 0;
    for (; i + 1 < length; i += 2)
        sum += ((uint32_t)data[i] << 8) | data[i + 1];
    if (i < length) sum += (uint32_t)data[i] << 8;
    while (sum >> 16) sum = (sum & 0xffffU) + (sum >> 16);
    return (uint16_t)(~sum & 0xffffU);
}

uint16_t transport_checksum(const uint32_t source_ip, const uint32_t destination_ip,
                            uint8_t protocol, const uint8_t *segment, size_t length) {
    uint32_t sum = 0;
    uint8_t pseudo[12];
    pseudo[0]=(uint8_t)(source_ip>>24); pseudo[1]=(uint8_t)(source_ip>>16);
    pseudo[2]=(uint8_t)(source_ip>>8); pseudo[3]=(uint8_t)source_ip;
    pseudo[4]=(uint8_t)(destination_ip>>24); pseudo[5]=(uint8_t)(destination_ip>>16);
    pseudo[6]=(uint8_t)(destination_ip>>8); pseudo[7]=(uint8_t)destination_ip;
    pseudo[8]=0; pseudo[9]=protocol;
    pseudo[10]=(uint8_t)(length>>8); pseudo[11]=(uint8_t)length;
    size_t i;
    for (i=0;i+1<12;i+=2) sum += ((uint32_t)pseudo[i]<<8)|pseudo[i+1];
    for (i=0;i+1<length;i+=2) sum += ((uint32_t)segment[i]<<8)|segment[i+1];
    if (i<length) sum += (uint32_t)segment[i]<<8;
    while (sum>>16) sum=(sum&0xffffU)+(sum>>16);
    return (uint16_t)(~sum&0xffffU);
}

void format_mac(const uint8_t mac[6], char *output, size_t output_size) {
    if (output && output_size)
        snprintf(output, output_size, "%02x:%02x:%02x:%02x:%02x:%02x",
                 mac[0],mac[1],mac[2],mac[3],mac[4],mac[5]);
}

void format_ipv4(uint32_t address, char *output, size_t output_size) {
    if (output && output_size)
        snprintf(output, output_size, "%u.%u.%u.%u",
                 (unsigned)((address>>24)&255),(unsigned)((address>>16)&255),
                 (unsigned)((address>>8)&255),(unsigned)(address&255));
}

void format_tcp_flags(uint8_t flags, char *output, size_t output_size) {
    if (!output || !output_size) return;
    char *p=output; size_t left=output_size;
#define FLAG(ch) do { if(left>1){*p++=(ch);left--;}} while(0)
    if(flags&0x01) { FLAG('F'); }
    if(flags&0x02) { FLAG('S'); }
    if(flags&0x04) { FLAG('R'); }
    if(flags&0x08) { FLAG('P'); }
    if(flags&0x20) { FLAG('U'); }
    if(flags&0x40) { FLAG('E'); }
    if(flags&0x80) { FLAG('W'); }
    if(flags&0x10) { FLAG('.'); }
    if(p==output){FLAG('n');FLAG('o');FLAG('n');FLAG('e');}
#undef FLAG
    *p='\0';
}

void flow_table_init(FlowTable *table) { if(table) memset(table,0,sizeof(*table)); }

void flow_table_add(FlowTable *table, uint32_t address_a, uint16_t port_a,
                    uint32_t address_b, uint16_t port_b, uint8_t protocol,
                    uint32_t original_length) {
    if(!table) return;
    for(size_t i=0;i<table->count;i++){
        Flow *f=&table->flows[i];
        if(f->protocol==protocol &&
           ((f->address_a==address_a&&f->port_a==port_a&&f->address_b==address_b&&f->port_b==port_b)||
            (f->address_a==address_b&&f->port_a==port_b&&f->address_b==address_a&&f->port_b==port_a))){
            f->packets++; f->bytes+=original_length; return;
        }
    }
    if(table->count>=FLOW_MAX) return;
    Flow *f=&table->flows[table->count++];
    f->address_a=address_a; f->port_a=port_a; f->address_b=address_b; f->port_b=port_b;
    f->protocol=protocol; f->packets=1; f->bytes=original_length;
}

void decode_frame(const uint8_t *frame, size_t captured_length, uint32_t original_length, FILE *output) {
    EthernetHeader eth;
    if(parse_ethernet(frame,captured_length,&eth)!=PARSE_OK){fputs("malformed Ethernet",output);return;}
    if(eth.ether_type==0x0806){
        ArpHeader arp;
        if(parse_arp(frame+14,captured_length-14,&arp)!=PARSE_OK){fputs("malformed ARP",output);return;}
        char mac[18],sender[16],target[16]; format_mac(arp.sender_mac,mac,sizeof(mac));
        format_ipv4(arp.sender_ip,sender,sizeof(sender)); format_ipv4(arp.target_ip,target,sizeof(target));
        if(arp.operation==1) fprintf(output,"ARP request who-has %s tell %s",target,sender);
        else if(arp.operation==2) fprintf(output,"ARP reply %s is-at %s",sender,mac);
        else fprintf(output,"ARP op=%u",arp.operation);
        return;
    }
    if(eth.ether_type!=0x0800){fprintf(output,"Ethernet type=0x%04x",eth.ether_type);return;}

    IPv4Header ip;
    if(parse_ipv4(frame+14,captured_length-14,&ip)!=PARSE_OK){fputs("malformed IPv4",output);return;}
    size_t ip_available=captured_length-14;
    if((size_t)ip.total_length>ip_available && captured_length>=original_length){
        fputs("malformed IPv4",output);return;
    }
    char source[16],destination[16]; format_ipv4(ip.source_ip,source,sizeof(source));
    format_ipv4(ip.destination_ip,destination,sizeof(destination));
    if(internet_checksum(frame+14,(size_t)ip.ihl*4)!=0){
        fprintf(output,"IPv4 %s > %s proto=%u bad-header-cksum",source,destination,ip.protocol);return;
    }
    if((ip.flags_fragment&0x2000)||(ip.flags_fragment&0x1fff)){
        fprintf(output,"IPv4 %s > %s proto=%u fragment",source,destination,ip.protocol);return;
    }

    size_t ihl=(size_t)ip.ihl*4;
    size_t transport_available=ip_available>ihl?ip_available-ihl:0;
    size_t payload_available=(size_t)ip.total_length>ihl?(size_t)ip.total_length-ihl:0;
    if(payload_available<transport_available) transport_available=payload_available;

    if(ip.protocol==6){
        TCPHeader tcp;
        if(transport_available<20||parse_tcp(frame+14+ihl,transport_available,&tcp)!=PARSE_OK){
            fputs("malformed TCP",output);return;
        }
        char flags[9]; format_tcp_flags(tcp.flags,flags,sizeof(flags));
        size_t tcp_header=(size_t)tcp.data_offset*4;
        uint32_t payload=payload_available>=tcp_header?(uint32_t)(payload_available-tcp_header):0;
        const char *status;
        if(captured_length<original_length&&(size_t)ip.total_length>ip_available) status="partial";
        else status=transport_checksum(ip.source_ip,ip.destination_ip,6,
                                       frame+14+ihl,payload_available)==0?"ok":"bad";
        fprintf(output,"TCP %s:%u > %s:%u [%s] seq=%" PRIu32 " ack=%" PRIu32 " win=%u len=%u cksum=%s",
                source,tcp.source_port,destination,tcp.destination_port,flags,tcp.sequence,
                tcp.acknowledgment,tcp.window,payload,status);
    }else if(ip.protocol==17){
        UDPHeader udp;
        if(transport_available<8||parse_udp(frame+14+ihl,transport_available,&udp)!=PARSE_OK||
           udp.length>payload_available){fputs("malformed UDP",output);return;}
        const char *status;
        if(udp.checksum==0) status="none";
        else if(captured_length<original_length&&udp.length>transport_available) status="partial";
        else status=transport_checksum(ip.source_ip,ip.destination_ip,17,
                                       frame+14+ihl,udp.length)==0?"ok":"bad";
        fprintf(output,"UDP %s:%u > %s:%u len=%u cksum=%s",source,udp.source_port,
                destination,udp.destination_port,udp.length-8,status);
    }else fprintf(output,"IPv4 %s > %s proto=%u",source,destination,ip.protocol);
}

PcapStatus report_capture(const uint8_t *data, size_t length, FILE *output, int summary_only) {
    PcapReader reader;
    PcapStatus status=pcap_reader_init(&reader,data,length);
    if(status!=PCAP_OK)return status;
    PcapRecord record; uint32_t first_sec=0,first_usec=0; uint32_t number=0;
    FlowTable flows; flow_table_init(&flows);
    for(;;){
        if(reader.position==reader.length)break;
        status=pcap_reader_next(&reader,&record);
        if(status!=PCAP_OK)return status;
        number++;
        if(number==1){first_sec=record.timestamp_sec;first_usec=record.timestamp_usec;}
        if(!summary_only){
            int64_t sec=(int64_t)record.timestamp_sec-(int64_t)first_sec;
            int64_t usec=(int64_t)record.timestamp_usec-(int64_t)first_usec;
            if(usec<0){sec--;usec+=1000000;}
            fprintf(output,"%" PRIu32 " %.6f ",number,(double)sec+(double)usec/1000000.0);
            decode_frame(record.frame,record.captured_length,record.original_length,output);
            fputc('\n',output);
        }

        EthernetHeader eth;
        if(parse_ethernet(record.frame,record.captured_length,&eth)==PARSE_OK&&eth.ether_type==0x0800){
            IPv4Header ip;
            if(parse_ipv4(record.frame+14,record.captured_length-14,&ip)==PARSE_OK){
                size_t ihl=(size_t)ip.ihl*4;
                size_t available=record.captured_length-14;
                if((size_t)ip.total_length>available && record.captured_length>=record.original_length) continue;
                if(internet_checksum(record.frame+14,ihl)!=0) continue;
                if((ip.flags_fragment&0x2000)||(ip.flags_fragment&0x1fff)) continue;
                size_t transport=available>ihl?available-ihl:0;
                size_t payload=ip.total_length>ihl?(size_t)ip.total_length-ihl:0;
                if(payload<transport)transport=payload;
                if(ip.protocol==6&&transport>=20){
                    TCPHeader tcp;
                    if(parse_tcp(record.frame+14+ihl,transport,&tcp)==PARSE_OK)
                        flow_table_add(&flows,ip.source_ip,tcp.source_port,ip.destination_ip,tcp.destination_port,6,record.original_length);
                }else if(ip.protocol==17&&transport>=8){
                    UDPHeader udp;
                    if(parse_udp(record.frame+14+ihl,transport,&udp)==PARSE_OK&&udp.length<=payload)
                        flow_table_add(&flows,ip.source_ip,udp.source_port,ip.destination_ip,udp.destination_port,17,record.original_length);
                }
            }
        }
    }
    if(!summary_only) fputc('\n',output);
    for(size_t i=0;i<flows.count;i++){
        Flow *f=&flows.flows[i]; char a[16],b[16];
        format_ipv4(f->address_a,a,sizeof(a));format_ipv4(f->address_b,b,sizeof(b));
        fprintf(output,"%s %s:%u <> %s:%u packets=%" PRIu32 " bytes=%" PRIu64 "%s",
                f->protocol==6?"TCP":"UDP",a,f->port_a,b,f->port_b,f->packets,f->bytes,
                i+1<flows.count?"\n":"\n");
    }
    return PCAP_OK;
}

char *get_greeting(const char *restrict name) {
    if(!name)return NULL;
    int length=snprintf(NULL,0,"Hello, %s!",name); if(length<0)return NULL;
    char *greeting=malloc((size_t)length+1); if(!greeting)return NULL;
    snprintf(greeting,(size_t)length+1,"Hello, %s!",name); return greeting;
}
