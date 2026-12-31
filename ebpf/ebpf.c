#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/tcp.h>
#include <linux/in.h>

#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

SEC("xdp")
int packet_filter(struct xdp_md *ctx){
	/* we need to specify the bounds that the 
	 * verifier would check to see if we handled
	 * correctly, because we want to ensure that 
	 * packet data is within bounds
	 */
	void *data = (void*)(long) ctx->data;
	void *data_end = (void*)(long) ctx->data_end;

	/* the ethernet header is about 14 bytes and
	 * is the beginning of our packet data so we
	 * check that eth + 1 which is the next data
	 * packet referencing the IP header is within
	 * the bounds as required by the verifier
	 */
	struct ethhdr* eth = data;
	if ((void *)(eth + 1) > data_end)
		return XDP_PASS;
	
	/* we perform some IP header verification here
	 * where we check if the next incoming protocol
	 * is ip and then we check the version and header
	 * length and calculate the total ip header length
	 */
	if (eth->h_proto != bpf_htons(ETH_P_IP))
		return XDP_PASS;

	struct iphdr* ip = (void *)(eth + 1);
	if ((void *)(ip + 1) > data_end)
		return XDP_PASS;

	if (ip->version != 4 || ip->ihl < 5) 
		return XDP_PASS;

	int ip_header_length = (ip->ihl * 4);
	if ((void *) ip + ip_header_length > data_end)
		return XDP_PASS;
	
	/* for this particular program we tend to allow
	 * packets for all protocols to pass the xdp attach
	 * hooks and only drop packets where the destination
	 * port is 9999 ...
	 */
	if (ip->protocol == IPPROTO_ICMP)
		return XDP_DROP;

	if (ip->protocol != IPPROTO_TCP)
		return XDP_PASS;

	/* according to the IP header structure we 
	 * have the flags and offset to be about 3 bits
	 * and 13 bits each where flags(3 bits) fragment_offset(13 bits)
	 * so (x[index] >> 13) & 0x07 would be for the flag and the 
	 * fragment offset would be x->offset & 0x1fff
	 */
	if (bpf_ntohs(ip->frag_off) & 0x1FFF)
		return XDP_PASS;

	struct tcphdr* tcp = (void *) ip + ip_header_length;
	if ((void *)(tcp + 1) > data_end)
		return XDP_PASS;

	__u16 dest_port = bpf_ntohs(tcp->dest);
	if (dest_port == 9999)
		return XDP_DROP;

	return XDP_PASS;
}

char LICENSE[] SEC("license") = "GPL";
