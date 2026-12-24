#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/tcp.h>
#include <linux/in.h>

#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

SEC("xdp")
int packet_filter(struct xdp_md *ctx){
	void *data = (void*)(long) ctx->data;
	void *data_end = (void*)(long) ctx->data_end;

	struct ethhdr* eth = data;
	if ((void *)(eth + 1) > data_end)
		return XDP_PASS;

	if (eth->h_proto != bpf_htons(ETH_P_IP))
		return XDP_PASS;

	struct iphdr* ip = (void *)(eth + 1);
	if ((void *)((void *)ip + 1) > data_end)
		return XDP_PASS;

	if (ip->version != 4 || ip->ihl < 5) 
		return XDP_PASS;

	int ip_header_length = (ip->ihl * 4);
	if ((void *) ip + ip_header_length > data_end)
		return XDP_PASS;

	if (ip->protocol != IPPROTO_TCP)
		return XDP_PASS;

	if (bpf_ntohs(ip->frag_off) & IP_OFFSET)
		return XDP_PASS;

	struct tcphdr* tcp = (void *) ip + ip_header_length;
	if ((void *)(tcp + 1) > data_end)
		return XDP_PASS;

	__be16 dest_port = bpf_ntohs(tcp->dest);
	if (dest_port == 9999)
		return XDP_DROP;
	
	return XDP_PASS;
}

char LICENSE[] SEC("license") = "GPL";
