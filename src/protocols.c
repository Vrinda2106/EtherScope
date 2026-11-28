#include <stdio.h>
#include <stdint.h>
#include <stddef.h>
#include "protocols.h"

static uint16_t read_be16(const uint8_t *data)
{
    return ((uint16_t)data[0] << 8) | data[1];
}

static void print_ip(const uint8_t *ip)
{
    printf("%u.%u.%u.%u",
           (unsigned)ip[0], (unsigned)ip[1],
           (unsigned)ip[2], (unsigned)ip[3]);
}

static void print_mac(const uint8_t *mac)
{
    for (int i = 0; i < 6; i++)
    {
        printf("%02X", (unsigned)mac[i]);

        if (i < 5)
            printf(":");
    }
}

/* TCP PARSER */

int parse_tcp(const uint8_t *packet, size_t length)
{
    if (length < 20)
    {
        printf("[ERROR] TCP header too short\n");
        return -1;
    }

    uint16_t source_port = read_be16(packet);
    uint16_t dest_port = read_be16(packet + 2);

    unsigned int header_length =
        (packet[12] >> 4) * 4;

    if (header_length < 20 ||
        header_length > length)
    {
        printf("[ERROR] Invalid TCP header length\n");
        return -1;
    }

    uint8_t flags = packet[13];

    printf("Transport Protocol: TCP\n");
    printf("Source Port: %u\n", (unsigned)source_port);
    printf("Destination Port: %u\n", (unsigned)dest_port);
    printf("TCP Header Length: %u bytes\n", header_length);

    printf("TCP Flags: ");

    if (flags & 0x02) printf("SYN ");
    if (flags & 0x10) printf("ACK ");
    if (flags & 0x01) printf("FIN ");
    if (flags & 0x04) printf("RST ");
    if (flags & 0x08) printf("PSH ");
    if (flags & 0x20) printf("URG ");
    if (flags & 0x40) printf("ECE ");
    if (flags & 0x80) printf("CWR ");

    printf("\n");

    return 0;
}

/* UDP PARSER */

int parse_udp(const uint8_t *packet, size_t length)
{
    if (length < 8)
    {
        printf("[ERROR] UDP header too short\n");
        return -1;
    }

    uint16_t source_port = read_be16(packet);
    uint16_t dest_port = read_be16(packet + 2);
    uint16_t udp_length = read_be16(packet + 4);

    if (udp_length < 8 || udp_length > length)
    {
        printf("[ERROR] Invalid UDP length\n");
        return -1;
    }

    printf("Transport Protocol: UDP\n");
    printf("Source Port: %u\n", (unsigned)source_port);
    printf("Destination Port: %u\n", (unsigned)dest_port);
    printf("UDP Length: %u bytes\n", (unsigned)udp_length);

    return 0;
}

/* IPV4 PARSER */

int parse_ipv4(const uint8_t *packet, size_t length)
{
    if (length < 20)
    {
        printf("[ERROR] IPv4 header too short\n");
        return -1;
    }

    unsigned int version = packet[0] >> 4;

    unsigned int header_length =
        (packet[0] & 0x0F) * 4;

    if (version != 4)
    {
        printf("[ERROR] Invalid IP version\n");
        return -1;
    }

    if (header_length < 20 || header_length > length)
    {
        printf("[ERROR] Invalid IPv4 header length\n");
        return -1;
    }

    uint16_t total_length = read_be16(packet + 2);

    if (total_length < header_length)
    {
        printf("[ERROR] Invalid IPv4 total length\n");
        return -1;
    }

    if (total_length > length)
    {
        printf("[ERROR] Truncated IPv4 packet\n");
        return -1;
    }

    uint8_t ttl = packet[8];
    uint8_t protocol = packet[9];

    printf("IP Version: %u\n", version);

    printf("Source IP: ");
    print_ip(packet + 12);

    printf("\nDestination IP: ");
    print_ip(packet + 16);

    printf("\nTTL: %u\n", (unsigned)ttl);
    printf("IP Header Length: %u bytes\n", header_length);
    printf("IP Total Length: %u bytes\n",
           (unsigned)total_length);

    uint16_t fragment = read_be16(packet + 6);

    if (fragment & 0x3FFF)
    {
        printf("[INFO] Fragmented IPv4 packet\n");
        printf("[INFO] Transport decoding skipped\n");
        return 0;
    }

    const uint8_t *payload = packet + header_length;

    size_t payload_length =
        total_length - header_length;

    switch (protocol)
    {
        case 6:
            return parse_tcp(payload, payload_length);

        case 17:
            return parse_udp(payload, payload_length);

        case 1:
            printf("Transport Protocol: ICMP\n");
            break;

        default:
            printf("IP Protocol Number: %u\n",
                   (unsigned)protocol);
            break;
    }

    return 0;
}

/* ARP PARSER */

int parse_arp(const uint8_t *packet, size_t length)
{
    if (length < 8)
    {
        printf("[ERROR] ARP header too short\n");
        return -1;
    }

    uint16_t hardware_type = read_be16(packet);
    uint16_t protocol_type = read_be16(packet + 2);

    uint8_t hardware_length = packet[4];
    uint8_t protocol_length = packet[5];

    uint16_t operation = read_be16(packet + 6);

    size_t required_length =
        8 + 2 * hardware_length + 2 * protocol_length;

    if (length < required_length)
    {
        printf("[ERROR] Truncated ARP packet\n");
        return -1;
    }

    if (hardware_type != 1 ||
        protocol_type != 0x0800 ||
        hardware_length != 6 ||
        protocol_length != 4)
    {
        printf("[INFO] Unsupported ARP address format\n");
        return 0;
    }

    printf("ARP Operation: ");

    if (operation == 1)
        printf("Request\n");
    else if (operation == 2)
        printf("Reply\n");
    else
        printf("%u\n", (unsigned)operation);

    printf("Sender MAC: ");
    print_mac(packet + 8);

    printf("\nSender IP: ");
    print_ip(packet + 14);

    printf("\nTarget MAC: ");
    print_mac(packet + 18);

    printf("\nTarget IP: ");
    print_ip(packet + 24);

    printf("\n");

    return 0;
}
