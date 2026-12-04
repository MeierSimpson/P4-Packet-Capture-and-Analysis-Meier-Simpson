#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include "harness/unity.h"
#include "../src/lab.h"

void setUp(void) {}
void tearDown(void) {}

static void put_u16(uint8_t *p, uint16_t value) {
    p[0]=(uint8_t)(value>>8); p[1]=(uint8_t)value;
}

static void put_u32(uint8_t *p, uint32_t value) {
    p[0]=(uint8_t)(value>>24); p[1]=(uint8_t)(value>>16);
    p[2]=(uint8_t)(value>>8); p[3]=(uint8_t)value;
}

static uint8_t *read_file(const char *path, size_t *size) {
    FILE *file=fopen(path,"rb"); if(!file)return NULL;
    fseek(file,0,SEEK_END); long length=ftell(file); rewind(file);
    if(length<0){fclose(file);return NULL;}
    uint8_t *data=malloc((size_t)length); if(!data){fclose(file);return NULL;}
    if(fread(data,1,(size_t)length,file)!=(size_t)length){free(data);fclose(file);return NULL;}
    fclose(file); *size=(size_t)length; return data;
}

static size_t normalize_line_endings(void *buffer, size_t length) {
    uint8_t *bytes=buffer;
    size_t normalized_length=0;
    for(size_t i=0;i<length;i++){
        if(bytes[i]=='\r'&&i+1<length&&bytes[i+1]=='\n')continue;
        bytes[normalized_length++]=bytes[i];
    }
    return normalized_length;
}

static void make_pcap_header(uint8_t header[24], int big_endian) {
    memset(header,0,24);
    if(big_endian){
        header[0]=0xa1;header[1]=0xb2;header[2]=0xc3;header[3]=0xd4;
        put_u16(header+4,2);put_u16(header+6,4);put_u32(header+16,65535);put_u32(header+20,1);
    }else{
        header[0]=0xd4;header[1]=0xc3;header[2]=0xb2;header[3]=0xa1;
        header[4]=2;header[6]=4;
        header[16]=(uint8_t)255;header[17]=(uint8_t)255;header[20]=1;
    }
}

void test_get_greeting(void) {
    char *greeting=get_greeting("Alice"); TEST_ASSERT_NOT_NULL(greeting);
    TEST_ASSERT_EQUAL_STRING("Hello, Alice!",greeting); free(greeting);
    TEST_ASSERT_NULL(get_greeting(NULL));
}

void test_ethernet_parser(void) {
    uint8_t bytes[14]={0}; bytes[12]=0x08;bytes[13]=0x00;
    EthernetHeader header;
    TEST_ASSERT_EQUAL(PARSE_OK,parse_ethernet(bytes,14,&header));
    TEST_ASSERT_EQUAL_UINT16(0x0800,header.ether_type);
    TEST_ASSERT_EQUAL(PARSE_MALFORMED,parse_ethernet(bytes,13,&header));
}

void test_arp_parser_malformed_cases(void) {
    uint8_t bytes[28]={0}; ArpHeader header;
    TEST_ASSERT_EQUAL(PARSE_MALFORMED,parse_arp(bytes,27,&header));
    put_u16(bytes,1);put_u16(bytes+2,0x0800);bytes[4]=6;bytes[5]=4;
    TEST_ASSERT_EQUAL(PARSE_OK,parse_arp(bytes,28,&header));
    bytes[4]=5; TEST_ASSERT_EQUAL(PARSE_MALFORMED,parse_arp(bytes,28,&header));
}

void test_ipv4_parser_malformed_cases(void) {
    uint8_t bytes[20]={0}; IPv4Header header;
    TEST_ASSERT_EQUAL(PARSE_MALFORMED,parse_ipv4(bytes,19,&header));
    bytes[0]=0x45;put_u16(bytes+2,20);
    TEST_ASSERT_EQUAL(PARSE_OK,parse_ipv4(bytes,20,&header));
    uint8_t options[24]={0};options[0]=0x65;put_u16(options+2,24);
}

void test_tcp_udp_parsers(void) {
    uint8_t tcp[20]={0};tcp[12]=0x50;tcp[13]=0x12;
    TCPHeader th;TEST_ASSERT_EQUAL(PARSE_OK,parse_tcp(tcp,20,&th));
    TEST_ASSERT_EQUAL(PARSE_MALFORMED,parse_tcp(tcp,19,&th));tcp[12]=0x40;
    TEST_ASSERT_EQUAL(PARSE_MALFORMED,parse_tcp(tcp,20,&th));

    uint8_t udp[8]={0};put_u16(udp+4,8);UDPHeader uh;
    TEST_ASSERT_EQUAL(PARSE_OK,parse_udp(udp,8,&uh));
    put_u16(udp+4,7);TEST_ASSERT_EQUAL(PARSE_MALFORMED,parse_udp(udp,8,&uh));
}

void test_formatting(void) {
    char text[32]; uint8_t mac[6]={0,34,95,77,94,111};
    format_mac(mac,text,sizeof(text));TEST_ASSERT_EQUAL_STRING("00:22:5f:4d:5e:6f",text);
    format_ipv4(0x44550265U,text,sizeof(text));TEST_ASSERT_EQUAL_STRING("68.85.2.101",text);
    format_tcp_flags(0x93,text,sizeof(text));TEST_ASSERT_EQUAL_STRING("FSW.",text);
}

void test_internet_checksum(void) {
    uint8_t odd[]={0x12,0x34,0x56};
    TEST_ASSERT_EQUAL_UINT16(0x97cb,internet_checksum(odd,sizeof(odd)));
    uint8_t carry[]={0xff,0xff,0xff,0xff,0xff,0xff};
    TEST_ASSERT_EQUAL_UINT16(0x0000,internet_checksum(carry,6));
    uint8_t odd_carry[]={0xff,0xff,0xff};
    TEST_ASSERT_EQUAL_UINT16(0x00ff,internet_checksum(odd_carry,3));
}

void test_pcap_reader_byte_orders(void) {
    uint8_t little[24]; uint8_t big[24]; make_pcap_header(little,0);make_pcap_header(big,1);
    PcapReader reader;
    TEST_ASSERT_EQUAL(PCAP_OK,pcap_reader_init(&reader,little,24));TEST_ASSERT_EQUAL_INT(1,reader.little_endian);
    TEST_ASSERT_EQUAL(PCAP_OK,pcap_reader_init(&reader,big,24));TEST_ASSERT_EQUAL_INT(0,reader.little_endian);
}

void test_pcap_reader_header_validation(void) {
    uint8_t header[24];PcapReader reader;
    memset(header,0,sizeof(header));
    TEST_ASSERT_EQUAL(PCAP_ERROR_BAD_MAGIC,pcap_reader_init(&reader,header,sizeof(header)));

    make_pcap_header(header,0);header[4]=3;
    TEST_ASSERT_EQUAL(PCAP_ERROR_BAD_VERSION,pcap_reader_init(&reader,header,sizeof(header)));

    make_pcap_header(header,0);header[6]=3;
    TEST_ASSERT_EQUAL(PCAP_ERROR_BAD_VERSION,pcap_reader_init(&reader,header,sizeof(header)));

    make_pcap_header(header,0);header[20]=0;
    TEST_ASSERT_EQUAL(PCAP_ERROR_BAD_LINKTYPE,pcap_reader_init(&reader,header,sizeof(header)));
}

void test_pcap_reader_cutoffs(void) {
    uint8_t data[7]={0};PcapReader reader;
    TEST_ASSERT_EQUAL(PCAP_ERROR_SHORT_HEADER,pcap_reader_init(&reader,data,7));
    uint8_t header[24];make_pcap_header(header,0);
    TEST_ASSERT_EQUAL(PCAP_ERROR_SHORT_RECORD_HEADER,pcap_reader_init(&reader,header,24)==PCAP_OK ? pcap_reader_next(&reader,NULL) : PCAP_ERROR_SHORT_RECORD_HEADER);

    uint8_t record[40];memcpy(record,header,24);memset(record+24,0,16);record[32]=100;record[36]=100;
    PcapStatus status=pcap_reader_init(&reader,record,40);TEST_ASSERT_EQUAL(PCAP_OK,status);
    PcapRecord parsed_record;
    TEST_ASSERT_EQUAL(PCAP_ERROR_SHORT_RECORD_DATA,pcap_reader_next(&reader,&parsed_record));

    uint8_t partial_record[24+PCAP_RECORD_HEADER_SIZE-1]={0};
    make_pcap_header(partial_record,0);
    TEST_ASSERT_EQUAL(PCAP_OK,pcap_reader_init(&reader,partial_record,sizeof(partial_record)));
    TEST_ASSERT_EQUAL(PCAP_ERROR_SHORT_RECORD_HEADER,pcap_reader_next(&reader,&parsed_record));
}

void test_pcap_next_record(void) {
    uint8_t data[24+PCAP_RECORD_HEADER_SIZE]={0};
    make_pcap_header(data,0);
    PcapReader reader;PcapRecord record;
    TEST_ASSERT_EQUAL(PCAP_OK,pcap_reader_init(&reader,data,sizeof(data)));
    TEST_ASSERT_EQUAL(PCAP_OK,pcap_next_record(&reader,&record));
    TEST_ASSERT_EQUAL_UINT32(0,record.captured_length);
}

void test_pcap_reader_pcapng_and_record_errors(void) {
    uint8_t pcapng[24]={0x0a,0x0d,0x0d,0x0a};PcapReader reader;
    TEST_ASSERT_EQUAL(PCAP_ERROR_PCAPNG,pcap_reader_init(&reader,pcapng,24));
    uint8_t header[24];make_pcap_header(header,0);PcapRecord record;
    uint8_t bad[40];memcpy(bad,header,24);bad[32]=10;bad[36]=9;
    TEST_ASSERT_EQUAL(PCAP_OK,pcap_reader_init(&reader,bad,40));
    TEST_ASSERT_EQUAL(PCAP_ERROR_CAPTURE_TOO_LONG,pcap_reader_next(&reader,&record));
}

void test_ipv4_options_transport_offset(void) {
    uint8_t frame[60]={0};
    frame[12]=0x08;frame[13]=0x00;
    frame[14]=0x46;put_u16(frame+16,24);frame[23]=17;
    EthernetHeader eth;TEST_ASSERT_EQUAL(PARSE_OK,parse_ethernet(frame,60,&eth));
    IPv4Header ip;TEST_ASSERT_EQUAL(PARSE_OK,parse_ipv4(frame+14,46,&ip));
    TEST_ASSERT_EQUAL_UINT8(6,ip.ihl);
    TEST_ASSERT_EQUAL_UINT16(24,ip.total_length);
}

void test_padding_payload_and_snaplen(void) {
    uint8_t udp_frame[60]={0};udp_frame[12]=0x08;udp_frame[13]=0x00;
    udp_frame[14]=0x45;put_u16(udp_frame+16,33);udp_frame[23]=17;
    put_u16(udp_frame+24,0xc0a8);put_u16(udp_frame+26,0x0101);put_u16(udp_frame+28,0xc0a8);put_u16(udp_frame+30,0x0102);
    put_u16(udp_frame+34,1234);put_u16(udp_frame+36,80);put_u16(udp_frame+38,13);udp_frame[42]='x';
    put_u16(udp_frame+24,0);
    put_u16(udp_frame+24,internet_checksum(udp_frame+14,20));
    FILE *output=tmpfile();TEST_ASSERT_NOT_NULL(output);
    decode_frame(udp_frame,60,60,output);rewind(output);char text[128]={0};fread(text,1,sizeof(text)-1,output);
    TEST_ASSERT_TRUE(strstr(text,"len=5")!=NULL);TEST_ASSERT_TRUE(strstr(text,"cksum=none")!=NULL);fclose(output);

    uint8_t snap[96]={0};PcapRecord record;
    uint8_t pcap[24+16+96];memset(pcap,0,sizeof(pcap));make_pcap_header(pcap,0);
    pcap[32]=96;pcap[36]=220;pcap[37]=5;
    PcapReader reader;TEST_ASSERT_EQUAL(PCAP_OK,pcap_reader_init(&reader,pcap,sizeof(pcap)));
    TEST_ASSERT_EQUAL(PCAP_OK,pcap_reader_next(&reader,&record));TEST_ASSERT_EQUAL_UINT32(96,record.captured_length);
    TEST_ASSERT_EQUAL_UINT32(1500,record.original_length);(void)snap;
}

void test_flow_reverse_direction(void) {
    FlowTable table;flow_table_init(&table);
    flow_table_add(&table,0x0a000001U,80,0x0a000002U,12345,6,60);
    flow_table_add(&table,0x0a000002U,12345,0x0a000001U,80,6,60);
    TEST_ASSERT_EQUAL_UINT(1,table.count);TEST_ASSERT_EQUAL_UINT32(2,table.flows[0].packets);
    TEST_ASSERT_EQUAL_UINT64(120,table.flows[0].bytes);
}

void test_capture_reports(void) {
    size_t size;uint8_t *data=read_file("p4-captures/malformed.pcap",&size);
    TEST_ASSERT_NOT_NULL(data);FILE *output=tmpfile();TEST_ASSERT_NOT_NULL(output);
    TEST_ASSERT_EQUAL(PCAP_OK,report_capture(data,size,output,0));rewind(output);
    char actual[4096]={0};fread(actual,1,sizeof(actual)-1,output);
    uint8_t *expected;size_t expected_size;expected=read_file("p4-captures/malformed.txt",&expected_size);
    TEST_ASSERT_NOT_NULL(expected);
    expected_size=normalize_line_endings(expected,expected_size);
    size_t actual_size=normalize_line_endings(actual,strlen(actual));
    TEST_ASSERT_EQUAL_size_t(expected_size,actual_size);
    TEST_ASSERT_EQUAL_MEMORY(expected,actual,expected_size);free(expected);fclose(output);free(data);
}

void test_capture_fixtures(void) {
    const char *paths[]={"p4-captures/day-in-the-life.pcap","p4-captures/day-in-the-life-be.pcap","p4-captures/snaplen.pcap","p4-captures/truncated.pcap","p4-captures/malformed.pcap"};
    for(size_t i=0;i<5;i++){
        size_t size;uint8_t *data=read_file(paths[i],&size);TEST_ASSERT_NOT_NULL(data);
        FILE *output=tmpfile();TEST_ASSERT_NOT_NULL(output);
        PcapStatus status=report_capture(data,size,output,0);
        if(i==3)TEST_ASSERT_NOT_EQUAL(PCAP_OK,status);else TEST_ASSERT_EQUAL(PCAP_OK,status);
        fclose(output);free(data);
    }
}

int main(void) {
    UNITY_BEGIN();
    RUN_TEST(test_get_greeting);RUN_TEST(test_ethernet_parser);
    RUN_TEST(test_arp_parser_malformed_cases);RUN_TEST(test_ipv4_parser_malformed_cases);
    RUN_TEST(test_tcp_udp_parsers);RUN_TEST(test_formatting);RUN_TEST(test_internet_checksum);
    RUN_TEST(test_pcap_reader_byte_orders);RUN_TEST(test_pcap_reader_header_validation);
    RUN_TEST(test_pcap_reader_cutoffs);RUN_TEST(test_pcap_next_record);
    RUN_TEST(test_pcap_reader_pcapng_and_record_errors);RUN_TEST(test_ipv4_options_transport_offset);
    RUN_TEST(test_padding_payload_and_snaplen);RUN_TEST(test_flow_reverse_direction);
    RUN_TEST(test_capture_reports);RUN_TEST(test_capture_fixtures);
    return UNITY_END();
}
