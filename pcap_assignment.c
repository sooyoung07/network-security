#include <pcap.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <arpa/inet.h>
#include <netinet/in.h>

#include "myheader.h"

void print_mac(unsigned char *mac)
{
    printf("%02x:%02x:%02x:%02x:%02x:%02x",
           mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
}

void print_http_message(const unsigned char *payload, int payload_len)
{
    int i;

    printf("\n[HTTP Message / Application Data]\n");

    for (i = 0; i < payload_len; i++) {
        
        if (isprint(payload[i]) ||
            payload[i] == '\n' ||
            payload[i] == '\r' ||
            payload[i] == '\t') {
            printf("%c", payload[i]);
        } else {
            printf(".");
        }
    }

    printf("\n");
}

void got_packet(u_char *args, const struct pcap_pkthdr *header, const u_char *packet)
{
    struct ethheader *eth;
    struct ipheader *ip;
    struct tcpheader *tcp;

    int ethernet_header_len;
    int ip_header_len;
    int tcp_header_len;
    int total_header_len;
    int ip_total_len;
    int payload_len;

    const unsigned char *payload;

    printf("\n====================================================\n");
    printf("Captured Packet Length: %d bytes\n", header->len);

    ethernet_header_len = sizeof(struct ethheader);

    if (header->caplen < ethernet_header_len) {
        printf("Packet is too short for Ethernet header.\n");
        return;
    }

    eth = (struct ethheader *)packet;

    printf("\n[Ethernet Header]\n");
    printf("Source MAC      : ");
    print_mac(eth->ether_shost);
    printf("\n");

    printf("Destination MAC : ");
    print_mac(eth->ether_dhost);
    printf("\n");

    if (ntohs(eth->ether_type) != 0x0800) {
        printf("\nNot an IPv4 packet. Ignored.\n");
        return;
    }

    ip = (struct ipheader *)(packet + ethernet_header_len);

    ip_header_len = ip->iph_ihl * 4;

    if (header->caplen < ethernet_header_len + ip_header_len) {
        printf("Packet is too short for IP header.\n");
        return;
    }

    printf("\n[IP Header]\n");
    printf("Source IP      : %s\n", inet_ntoa(ip->iph_sourceip));
    printf("Destination IP : %s\n", inet_ntoa(ip->iph_destip));
    printf("IP Header Len  : %d bytes\n", ip_header_len);

    if (ip->iph_protocol != IPPROTO_TCP) {
        printf("\nNot a TCP packet. Ignored.\n");
        return;
    }

    tcp = (struct tcpheader *)(packet + ethernet_header_len + ip_header_len);

    tcp_header_len = ((tcp->tcp_offx2 & 0xf0) >> 4) * 4;

    if (tcp_header_len < 20) {
        printf("Invalid TCP header length.\n");
        return;
    }

    if (header->caplen < ethernet_header_len + ip_header_len + tcp_header_len) {
        printf("Packet is too short for TCP header.\n");
        return;
    }

    printf("\n[TCP Header]\n");
    printf("Source Port      : %d\n", ntohs(tcp->tcp_sport));
    printf("Destination Port : %d\n", ntohs(tcp->tcp_dport));
    printf("TCP Header Len   : %d bytes\n", tcp_header_len);

    total_header_len = ethernet_header_len + ip_header_len + tcp_header_len;

    ip_total_len = ntohs(ip->iph_len);

    payload_len = ip_total_len - ip_header_len - tcp_header_len;

    printf("\n[Payload Info]\n");
    printf("Payload Length : %d bytes\n", payload_len);

    if (payload_len <= 0) {
        printf("No HTTP Message / Payload\n");
        return;
    }

    if (header->caplen < total_header_len) {
        printf("Captured packet is shorter than calculated header length.\n");
        return;
    }

    if (payload_len > header->caplen - total_header_len) {
        payload_len = header->caplen - total_header_len;
    }

    payload = packet + total_header_len;

    print_http_message(payload, payload_len);
}

int main()
{
    pcap_t *handle;
    char errbuf[PCAP_ERRBUF_SIZE];
    char *dev;

    struct bpf_program fp;
    char filter_exp[] = "tcp";

    bpf_u_int32 net;
    bpf_u_int32 mask;

    dev = pcap_lookupdev(errbuf);

    if (dev == NULL) {
        fprintf(stderr, "Couldn't find default device: %s\n", errbuf);
        return 1;
    }

    printf("Device: %s\n", dev);

    if (pcap_lookupnet(dev, &net, &mask, errbuf) == -1) {
        fprintf(stderr, "Couldn't get netmask for device %s: %s\n", dev, errbuf);
        net = 0;
        mask = 0;
    }

    handle = pcap_open_live(dev, BUFSIZ, 1, 1000, errbuf);

    if (handle == NULL) {
        fprintf(stderr, "Couldn't open device %s: %s\n", dev, errbuf);
        return 1;
    }

    if (pcap_compile(handle, &fp, filter_exp, 0, net) == -1) {
        fprintf(stderr, "Couldn't parse filter %s: %s\n",
                filter_exp, pcap_geterr(handle));
        pcap_close(handle);
        return 1;
    }

    if (pcap_setfilter(handle, &fp) == -1) {
        fprintf(stderr, "Couldn't install filter %s: %s\n",
                filter_exp, pcap_geterr(handle));
        pcap_freecode(&fp);
        pcap_close(handle);
        return 1;
    }

    printf("Start packet sniffing...\n");
    printf("Filter: TCP only\n");
    printf("Press Ctrl + C to stop.\n");

    pcap_loop(handle, -1, got_packet, NULL);

    pcap_freecode(&fp);
    pcap_close(handle);

    return 0;
}
