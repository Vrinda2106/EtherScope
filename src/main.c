#include <time.h>
#include <unistd.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <pcap/pcap.h>
#include "ethernet.h"

static int list_interfaces(void)
{
    pcap_if_t *interfaces;
    char errbuf[PCAP_ERRBUF_SIZE];
    int count = 0;

    if (pcap_findalldevs(&interfaces, errbuf) == -1)
    {
        fprintf(stderr, "Error: %s\n", errbuf);
        return 1;
    }

    for (pcap_if_t *device = interfaces;
         device != NULL;
         device = device->next)
    {
        printf("[%d] %s\n", ++count, device->name);
    }

    printf("Total interfaces: %d\n", count);

    pcap_freealldevs(interfaces);
    return 0;
}

static int analyze_pcap(const char *filename)
{
    char errbuf[PCAP_ERRBUF_SIZE];

    pcap_t *handle = pcap_open_offline(filename, errbuf);

    if (handle == NULL)
    {
        fprintf(stderr, "PCAP Error: %s\n", errbuf);
        return 1;
    }

    if (pcap_datalink(handle) != DLT_EN10MB)
    {
        fprintf(stderr, "Unsupported link-layer type\n");
        pcap_close(handle);
        return 1;
    }

    struct pcap_pkthdr *header;
    const u_char *packet;

    int result;
    unsigned int total = 0;
    unsigned int valid = 0;
    unsigned int malformed = 0;

    while ((result = pcap_next_ex(
                handle, &header, &packet)) >= 0)
    {
        if (result == 0)
            continue;

        total++;

        printf("\n============================\n");
        printf("Packet #%u\n", total);
        printf("Captured length: %u bytes\n",
               header->caplen);

        if (parse_ethernet(packet, header->caplen) == 0)
            valid++;
        else
            malformed++;
    }

    int status = 0;

    if (result == -1)
    {
        fprintf(stderr, "Read error: %s\n",
                pcap_geterr(handle));
        status = 1;
    }

    printf("\n======= ANALYSIS REPORT =======\n");
    printf("Total packets:     %u\n", total);
    printf("No parsing errors:  %u\n", valid);
    printf("Parsing errors:     %u\n", malformed);

    pcap_close(handle);

    return status;
}


static int analyze_live(const char *interface)
{
    char errbuf[PCAP_ERRBUF_SIZE];

    pcap_t *handle = pcap_open_live(
        interface, 65535, 0, 100, errbuf
    );

    if (handle == NULL)
    {
        fprintf(stderr, "Capture error: %s\n", errbuf);
        return 1;
    }

    if (pcap_datalink(handle) != DLT_EN10MB)
    {
        fprintf(stderr, "Unsupported link-layer type\n");
        pcap_close(handle);
        return 1;
    }

    if (pcap_setnonblock(handle, 1, errbuf) == -1)
    {
        fprintf(stderr, "Capture error: %s\n", errbuf);
        pcap_close(handle);
        return 1;
    }

    struct pcap_pkthdr *header;
    const u_char *packet;

    unsigned int total = 0;
    unsigned int malformed = 0;
    int status = 0;

    time_t start = time(NULL);

    printf("Live capture started on %s\n", interface);
    printf("Limit: 20 packets or 15 seconds\n");

    while (total < 20 && difftime(time(NULL), start) < 15)
    {
        int result = pcap_next_ex(
            handle, &header, &packet
        );

        if (result == 0)
        {
            sleep(1);
            continue;
        }

        if (result == -1)
        {
            fprintf(stderr, "%s\n", pcap_geterr(handle));
            status = 1;
            break;
        }

        if (result == -2)
            break;

        total++;

        printf("\n============================\n");
        printf("Packet #%u\n", total);
        printf("Captured length: %u bytes\n", header->caplen);

        if (parse_ethernet(packet, header->caplen) != 0)
            malformed++;
    }

    printf("\n======= LIVE CAPTURE REPORT =======\n");
    printf("Total packets: %u\n", total);
    printf("No parsing errors: %u\n", total - malformed);
    printf("Parsing errors: %u\n", malformed);

    pcap_close(handle);

    return status;
}

int main(int argc, char *argv[])
{
    printf("EtherScope v1.0 - Network Diagnostics\n");

    if (argc == 2 && strcmp(argv[1], "--interfaces") == 0)
        return list_interfaces();

    if (argc == 3 && strcmp(argv[1], "--read") == 0)
        return analyze_pcap(argv[2]);

    if (argc == 3 && strcmp(argv[1], "--live") == 0)
        return analyze_live(argv[2]);

    printf("Usage:\n");
    printf("  ./etherscope --interfaces\n");
    printf("  ./etherscope --live <interface>\n");
    printf("  ./etherscope --read <file.pcap>\n");

    return argc == 1 ? 0 : 1;
}
