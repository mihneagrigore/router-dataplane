#include "protocols.h"
#include "queue.h"
#include "lib.h"

#include <arpa/inet.h>
#include <stdlib.h>
#include <string.h>

#define IPV4_TYPE 0x0800
#define ARP_TYPE 0x0806
#define MAX_RTABLE_ENTRIES 100000
#define MAX_ARP_ENTRIES 1000

uint64_t interface_mac_val, dhost_val;

struct route_table_entry *rtable;
uint32_t rtable_len;

struct arp_table_entry *arp_table;
uint32_t arp_table_len;

struct queue* waiting_packets;
int pending_count = 0;

struct pending_packet {
    char buf[MAX_PACKET_LEN];
    size_t len;
    size_t out_interface;
    uint32_t next_hop_ip;
};

struct trie_node {
	struct trie_node *child[2];
	struct route_table_entry *route;
};

struct trie_node *route_trie_root = NULL;

struct trie_node *trie_node_create()
{
	struct trie_node *node = malloc(sizeof(*node));
	DIE(node == NULL, "malloc trie node");
	node->child[0] = NULL;
	node->child[1] = NULL;
	node->route = NULL;
	return node;
}

int prefix_len_from_mask(uint32_t mask)
{
	uint32_t host_mask = ntohl(mask);
	int len = 0;

	while (host_mask & 0x80000000u) {
		len++;
		host_mask <<= 1;
	}

	return len;
}

void trie_insert_route(struct route_table_entry *entry)
{
	int prefix_len = prefix_len_from_mask(entry->mask);
	uint32_t host_prefix = ntohl(entry->prefix);
	struct trie_node *node = route_trie_root;

	for (int bit_pos = 31; bit_pos >= 32 - prefix_len; --bit_pos) {
		int bit = (host_prefix >> bit_pos) & 1;
		if (node->child[bit] == NULL)
			node->child[bit] = trie_node_create();
		node = node->child[bit];
	}

	node->route = entry;
}

struct route_table_entry* route_table_search(uint32_t dest)
{
	if (route_trie_root == NULL)
		return NULL;

	uint32_t host_dest = ntohl(dest);
	struct trie_node *node = route_trie_root;
	struct route_table_entry *best_match = node->route;

	for (int bit_pos = 31; bit_pos >= 0; --bit_pos) {
		int bit = (host_dest >> bit_pos) & 1;
		if (node->child[bit] == NULL)
			break;

		node = node->child[bit];
		if (node->route != NULL)
			best_match = node->route;
	}

	return best_match;
}

uint8_t* search_arptable_mac(uint32_t nexthop_ip)
{

	for(int i = 0; i < arp_table_len; ++i)
		if(arp_table[i].ip == nexthop_ip)
			return arp_table[i].mac;

	return NULL;
}


struct ip_hdr* process_ipv4(void *buf)
{

	struct ip_hdr *iphdr = (struct ip_hdr *) buf;

	uint16_t header_checksum = iphdr->checksum;
	iphdr->checksum = 0;
	if(ntohs(header_checksum) != checksum((uint16_t*)iphdr, sizeof(struct ip_hdr)))
		return NULL;

	if(iphdr->ttl <= 1)
		return NULL;

	iphdr->ttl--;

	iphdr->checksum = htons(checksum((uint16_t*)iphdr, sizeof(struct ip_hdr)));

	return iphdr;
}

void send_icmp_echo_reply(char *buf, size_t len, size_t interface)
{
	struct ether_hdr *eth_hdr = (struct ether_hdr *) buf;
	struct ip_hdr *ip_hdr = (struct ip_hdr *) (buf + sizeof(struct ether_hdr));
	struct icmp_hdr *icmp_hdr = (struct icmp_hdr *) (buf + sizeof(struct ether_hdr) + sizeof(struct ip_hdr));

	uint8_t src_mac[6], dst_mac[6];
	memcpy(dst_mac, eth_hdr->ethr_shost, 6);
	get_interface_mac(interface, src_mac);
	memcpy(eth_hdr->ethr_shost, src_mac, 6);
	memcpy(eth_hdr->ethr_dhost, dst_mac, 6);

	uint32_t old_src = ip_hdr->source_addr;
	ip_hdr->source_addr = ip_hdr->dest_addr;
	ip_hdr->dest_addr = old_src;
	ip_hdr->ttl = 64;
	ip_hdr->proto = 1;
	ip_hdr->checksum = 0;
	ip_hdr->checksum = htons(checksum((uint16_t*)ip_hdr, sizeof(struct ip_hdr)));

	uint16_t icmp_len = ntohs(ip_hdr->tot_len) - sizeof(struct ip_hdr);
	icmp_hdr->mtype = 0;
	icmp_hdr->mcode = 0;
	icmp_hdr->check = 0;
	icmp_hdr->check = htons(checksum((uint16_t*)icmp_hdr, icmp_len));

	send_to_link(len, buf, interface);
}

void send_icmp_error(char *buf, size_t len, size_t interface, uint8_t type, uint8_t code)
{
	struct ether_hdr *eth_hdr = (struct ether_hdr *) buf;
	struct ip_hdr *old_ip_hdr = (struct ip_hdr *) (buf + sizeof(struct ether_hdr));

	char out_buf[MAX_PACKET_LEN];
	memset(out_buf, 0, MAX_PACKET_LEN);

	struct ether_hdr *out_eth_hdr = (struct ether_hdr *) out_buf;
	struct ip_hdr *out_ip_hdr = (struct ip_hdr *) (out_buf + sizeof(struct ether_hdr));
	struct icmp_hdr *out_icmp_hdr = (struct icmp_hdr *) (out_buf + sizeof(struct ether_hdr) + sizeof(struct ip_hdr));
	char *icmp_payload = out_buf + sizeof(struct ether_hdr) + sizeof(struct ip_hdr) + sizeof(struct icmp_hdr);

	uint8_t interface_mac[6];
	get_interface_mac(interface, interface_mac);
	memcpy(out_eth_hdr->ethr_shost, interface_mac, 6);
	memcpy(out_eth_hdr->ethr_dhost, eth_hdr->ethr_shost, 6);
	out_eth_hdr->ethr_type = htons(IPV4_TYPE);

	uint16_t available_ip_bytes = len - sizeof(struct ether_hdr);
	uint16_t wanted_payload = sizeof(struct ip_hdr) + 8;
	uint16_t copied_payload = available_ip_bytes < wanted_payload ? available_ip_bytes : wanted_payload;
	memcpy(icmp_payload, old_ip_hdr, copied_payload);

	out_ip_hdr->ver = 4;
	out_ip_hdr->ihl = 5;
	out_ip_hdr->tos = 0;
	out_ip_hdr->tot_len = htons(sizeof(struct ip_hdr) + sizeof(struct icmp_hdr) + copied_payload);
	out_ip_hdr->id = htons(1);
	out_ip_hdr->frag = 0;
	out_ip_hdr->ttl = 64;
	out_ip_hdr->proto = 1;
	out_ip_hdr->source_addr = inet_addr(get_interface_ip(interface));
	out_ip_hdr->dest_addr = old_ip_hdr->source_addr;
	out_ip_hdr->checksum = 0;
	out_ip_hdr->checksum = htons(checksum((uint16_t*)out_ip_hdr, sizeof(struct ip_hdr)));

	out_icmp_hdr->mtype = type;
	out_icmp_hdr->mcode = code;
	out_icmp_hdr->check = 0;
	out_icmp_hdr->check = htons(checksum((uint16_t*)out_icmp_hdr,
			sizeof(struct icmp_hdr) + copied_payload));

	send_to_link(sizeof(struct ether_hdr) + ntohs(out_ip_hdr->tot_len), out_buf, interface);
}

struct ether_hdr* process_arp_request(char *buf, size_t out_interface, uint32_t sender_ip, uint32_t target_ip)
{
	struct ether_hdr *eth_hdr = (struct ether_hdr *) buf;
	struct arp_hdr *arp = (struct arp_hdr *)(buf + sizeof(struct ether_hdr));
	uint8_t src_mac[6];
	uint8_t broadcast_mac[6] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
	uint8_t zero_mac[6] = {0, 0, 0, 0, 0, 0};

	get_interface_mac(out_interface, src_mac);

	eth_hdr->ethr_type = htons(ARP_TYPE);
	memcpy(eth_hdr->ethr_shost, src_mac, 6);
	memcpy(eth_hdr->ethr_dhost, broadcast_mac, 6);

	arp->hw_type = htons(1);
	arp->proto_type = htons(IPV4_TYPE);
	arp->hw_len = 6;
	arp->proto_len = 4;
	arp->opcode = htons(1);

	memcpy(arp->shwa, src_mac, 6);
	memcpy(arp->thwa, zero_mac, 6);
	arp->sprotoa = sender_ip;
	arp->tprotoa = target_ip;

	return eth_hdr;
}

int main(int argc, char *argv[])
{
	char buf[MAX_PACKET_LEN];

	// Do not modify this line
	init(argv + 2, argc - 2);

	waiting_packets = create_queue();

	rtable = (struct route_table_entry*)malloc(MAX_RTABLE_ENTRIES * sizeof(struct route_table_entry));
	rtable_len = read_rtable(argv[1], rtable);

	route_trie_root = trie_node_create();
	for (int i = 0; i < rtable_len; i++)
		trie_insert_route(&rtable[i]);

	arp_table = (struct arp_table_entry *)malloc(MAX_ARP_ENTRIES * sizeof(struct arp_table_entry));
	// arp_table_len = parse_arp_table("arp_table.txt", arp_table);
	arp_table_len = 0;

	while (1) {

		size_t interface;
		size_t len;

		interface = recv_from_any_link(buf, &len);
		DIE(interface < 0, "recv_from_any_links");

		if(len < 14)
			continue;

		struct ether_hdr *eth_hdr = (struct ether_hdr *) buf;

		uint8_t interface_mac[6];
		get_interface_mac(interface, interface_mac);

		interface_mac_val = 0;
		for(int i = 0; i < 6; ++i)
			interface_mac_val = (interface_mac_val << 8) | interface_mac[i];

		dhost_val = 0;
		for(int i = 0; i < 6; ++i)
			dhost_val = (dhost_val << 8) | eth_hdr->ethr_dhost[i];

		if (memcmp(interface_mac, eth_hdr->ethr_dhost, 6) != 0 &&
			memcmp(eth_hdr->ethr_dhost, "\xFF\xFF\xFF\xFF\xFF\xFF", 6) != 0)
			continue;

		switch(ntohs(eth_hdr->ethr_type)) {
			case IPV4_TYPE:
				struct ip_hdr *ip_hdr = (struct ip_hdr *) (buf + sizeof(struct ether_hdr));
				uint16_t original_checksum = ip_hdr->checksum;
				ip_hdr->checksum = 0;
				if (ntohs(original_checksum) != checksum((uint16_t*)ip_hdr, sizeof(struct ip_hdr)))
					continue;
				ip_hdr->checksum = original_checksum;

				uint32_t my_ip = inet_addr(get_interface_ip(interface));
				if (ip_hdr->dest_addr == my_ip && ip_hdr->proto == 1) {
					struct icmp_hdr *icmp_hdr = (struct icmp_hdr *) (buf + sizeof(struct ether_hdr) + sizeof(struct ip_hdr));
					if (icmp_hdr->mtype == 8)
						send_icmp_echo_reply(buf, len, interface);
					continue;
				}

				if (ip_hdr->ttl <= 1) {
					send_icmp_error(buf, len, interface, 11, 0);
					continue;
				}

				struct ip_hdr *result = process_ipv4(buf + sizeof(struct ether_hdr));
				if(result == NULL)
					continue;

				struct route_table_entry *route = route_table_search(result->dest_addr);

				if(route == NULL) {
					send_icmp_error(buf, len, interface, 3, 0);
					continue;
				}

				uint8_t *nexthop_mac = search_arptable_mac(route->next_hop);

				if (nexthop_mac == NULL) {
					struct pending_packet *p = malloc(sizeof(*p));
					DIE(!p, "malloc pending_packet");
					memcpy(p->buf, buf, len);
					p->len = len;
					p->out_interface = route->interface;
					p->next_hop_ip = route->next_hop;
					queue_enq(waiting_packets, p);
					pending_count++;

					uint32_t sender_ip = inet_addr(get_interface_ip(route->interface));
					process_arp_request(buf, route->interface, sender_ip, route->next_hop);
					send_to_link(sizeof(struct ether_hdr) + sizeof(struct arp_hdr), buf, route->interface);
					continue;
				}

				uint8_t output_interface_mac[6];
				get_interface_mac(route->interface, output_interface_mac);

				memcpy(eth_hdr->ethr_dhost, nexthop_mac, 6);
				memcpy(eth_hdr->ethr_shost, output_interface_mac, 6);

				send_to_link(len, buf, route->interface);

				break;

			case ARP_TYPE:

				struct arp_hdr *arp = (struct arp_hdr*)(buf + sizeof(struct ether_hdr));
				uint16_t arp_opcode = ntohs(arp->opcode);

				if (arp_opcode == 1) {
					uint32_t my_ip = inet_addr(get_interface_ip(interface));

					if (arp->tprotoa == my_ip) {
						uint8_t router_mac[6];
						uint8_t host_mac[6];
						uint32_t host_ip = arp->sprotoa;

						get_interface_mac(interface, router_mac);
						memcpy(host_mac, arp->shwa, 6);

						memcpy(eth_hdr->ethr_shost, router_mac, 6);
						memcpy(eth_hdr->ethr_dhost, host_mac, 6);
						eth_hdr->ethr_type = htons(ARP_TYPE);

						arp->hw_type = htons(1);
						arp->proto_type = htons(IPV4_TYPE);
						arp->hw_len = 6;
						arp->proto_len = 4;
						arp->opcode = htons(2);
						memcpy(arp->shwa, router_mac, 6);
						arp->sprotoa = my_ip;
						memcpy(arp->thwa, host_mac, 6);
						arp->tprotoa = host_ip;

						send_to_link(sizeof(struct ether_hdr) + sizeof(struct arp_hdr), buf, interface);
					}
				}

				if(arp_opcode == 2) {
					uint32_t sender_ip = arp->sprotoa;
					uint8_t sender_mac[6];
					memcpy(sender_mac, arp->shwa, 6);

					int found = 0;
					for(int i = 0; i < arp_table_len; ++i) {
						if(arp_table[i].ip == sender_ip) {
							memcpy(arp_table[i].mac, sender_mac, 6);
							found = 1;
							break;
						}
					}

					if(!found && arp_table_len < MAX_ARP_ENTRIES) {
						arp_table[arp_table_len].ip = sender_ip;
						memcpy(arp_table[arp_table_len++].mac, sender_mac, 6);
					}

					int to_process = pending_count;
					for(int i = 0; i < to_process && !queue_empty(waiting_packets); ++i) {
						struct pending_packet *p = (struct pending_packet *) queue_deq(waiting_packets);
						uint8_t *resolved_mac = search_arptable_mac(p->next_hop_ip);

						if(resolved_mac != NULL) {
							struct ether_hdr *pending_eth_hdr = (struct ether_hdr *) p->buf;
							uint8_t output_interface_mac[6];
							get_interface_mac(p->out_interface, output_interface_mac);

							memcpy(pending_eth_hdr->ethr_dhost, resolved_mac, 6);
							memcpy(pending_eth_hdr->ethr_shost, output_interface_mac, 6);
							send_to_link(p->len, p->buf, p->out_interface);

							free(p);
							pending_count--;
						} else {
							queue_enq(waiting_packets, p);
						}
					}
				}

				break;

			default:
				continue;
		}

	}

	return 0;
}

