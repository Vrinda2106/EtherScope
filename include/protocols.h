#ifndef PROTOCOLS_H
#define PROTOCOLS_H

#include <stdint.h>
#include <stddef.h>

int parse_ipv4(const uint8_t *packet, size_t length);
int parse_tcp(const uint8_t *packet, size_t length);
int parse_udp(const uint8_t *packet, size_t length);
int parse_arp(const uint8_t *packet, size_t length);

#endif
