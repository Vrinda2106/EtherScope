#ifndef ETHERNET_H
#define ETHERNET_H

#include <stddef.h>
#include <stdint.h>

int parse_ethernet(const uint8_t *packet, size_t length);

#endif
