#include <stdio.h>
#include <stdint.h>
#include <stddef.h>
#include "ethernet.h"
#include "protocols.h"

static void print_mac(const uint8_t *mac)
{
    for (int i = 0; i < 6; i++)
    {
        printf("%02X", (unsigned)mac[i]);

        if (i < 5)
            printf(":");
    }
}

static uint16_t read_be16(const uint8_t *data)
{
    return ((uint16_t)data[0] << 8) | data[1];
}

int parse_ethernet(const uint8_t *packet, size_t length)
{
    if (length < 14)
    {
        printf("[ERROR] Ethernet header too short\n");
        return -1;
    }

    printf("Destination MAC: ");
    print_mac(packet);

    printf("\nSource MAC: ");
    print_mac(packet + 6);

    uint16_t ethertype = read_be16(packet + 12);

    size_t offset = 14;

    printf("\nEtherType: 0x%04X\n",
           (unsigned)ethertype);

    if (ethertype == 0x8100)
    {
        if (length < 18)
        {
            printf("[ERROR] Truncated VLAN header\n");
            return -1;
        }

        uint16_t tci = read_be16(packet + 14);

        unsigned int vlan_id = tci & 0x0FFF;
        unsigned int priority = (tci >> 13) & 0x07;

        printf("VLAN ID: %u\n", vlan_id);
        printf("VLAN Priority: %u\n", priority);

        ethertype = read_be16(packet + 16);

        printf("Inner EtherType: 0x%04X\n",
               (unsigned)ethertype);

        offset = 18;
    }

    const uint8_t *payload = packet + offset;
    size_t payload_length = length - offset;

    switch (ethertype)
    {
        case 0x0800:
            printf("Protocol: IPv4\n");
            return parse_ipv4(payload, payload_length);

        case 0x0806:
            printf("Protocol: ARP\n");
            return parse_arp(payload, payload_length);

        case 0x86DD:
            printf("Protocol: IPv6 (not decoded)\n");
            break;

        default:
            printf("Protocol: Other\n");
            break;
    }

    return 0;
}
