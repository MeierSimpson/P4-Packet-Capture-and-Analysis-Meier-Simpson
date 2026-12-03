#include <stdlib.h>
#include <stdio.h>
#include "harness/unity.h"
#include "../src/lab.h"


void setUp(void) {
  printf("Setting up tests...\n");
}

void tearDown(void) {
  printf("Tearing down tests...\n");
}

void test_get_greeting(void) {
  char *greeting = get_greeting("Alice");
  TEST_ASSERT_NOT_NULL(greeting);
  TEST_ASSERT_EQUAL_STRING("Hello, Alice!", greeting);
  free(greeting);

  greeting = get_greeting(NULL);
  TEST_ASSERT_NULL(greeting);

  greeting = get_greeting("");
  TEST_ASSERT_NOT_NULL(greeting);
  TEST_ASSERT_EQUAL_STRING("Hello, !", greeting);
  free(greeting);
}

void test_header_parsers(void) {
  uint8_t ethernet[14] = {0};
  ethernet[12] = 0x08; ethernet[13] = 0x00;
  EthernetHeader eth;
  TEST_ASSERT_EQUAL(PARSE_OK, parse_ethernet(ethernet, sizeof(ethernet), &eth));
  TEST_ASSERT_EQUAL_UINT16(0x0800, eth.ether_type);

  uint8_t ipv4[20] = {0x45,0,0,20,0,0,0,0,64,17,0,0,10,0,0,1,10,0,0,2};
  IPv4Header ip;
  TEST_ASSERT_EQUAL(PARSE_OK, parse_ipv4(ipv4, sizeof(ipv4), &ip));
  TEST_ASSERT_EQUAL_UINT8(5, ip.ihl);
  TEST_ASSERT_EQUAL_UINT32(0x0a000001U, ip.source_ip);

  uint8_t tcp[20] = {0};
  tcp[12] = 0x50; tcp[13] = 0x12;
  TCPHeader segment;
  TEST_ASSERT_EQUAL(PARSE_OK, parse_tcp(tcp, sizeof(tcp), &segment));
  TEST_ASSERT_EQUAL_UINT8(5, segment.data_offset);

  char flags[9];
  format_tcp_flags(0x12, flags, sizeof(flags));
  TEST_ASSERT_EQUAL_STRING("S.", flags);
}

void test_pcap_reader_little_endian(void) {
  uint8_t pcap[24] = {0xd4,0xc3,0xb2,0xa1,2,0,4,0,0,0,0,0,0,0,0,0,96,0,0,0,1,0,0,0};
  PcapReader reader;
  TEST_ASSERT_EQUAL(PCAP_OK, pcap_reader_init(&reader, pcap, sizeof(pcap)));
  TEST_ASSERT_EQUAL_INT(1, reader.little_endian);
}

int main(void) {
  UNITY_BEGIN();
  RUN_TEST(test_get_greeting);
  RUN_TEST(test_header_parsers);
  RUN_TEST(test_pcap_reader_little_endian);
  return UNITY_END();
}
