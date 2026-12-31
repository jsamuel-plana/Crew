#include <cracks.h>
#include <linux/if.h>
#include <linux/ip.h>
#include <linux/if_ether.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <linux/bpf.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

/* firstly we need a blocklist because the XDP
 * uses this blocklist for immediate and quick
 * DDOS mitigation as it runs early in the process
 * even before the kernel allocates a socket buffer
 * and utilises the cpu. so what are the benefits
 * 
 * (i)  DDOS mitigations 
 * (ii) BPF verifications
 *
 * we try as much as possible to handle these issues
 * regarding malicious data packets early. we can also
 * add and remove ip addresses from the blocklist
 */
struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, 2048);
	__uint(map_flags, BPF_F_NO_PREALLOC);

	__type(key, struct lpm_trie_key);
	__type(value, blocked_value);

} blocklist SEC(".maps");

/* we're telling the kernel that this block of code
 * is an eXpress data path program and should treat
 * it as such. remember that there some checks we need
 * to do in order for the code to be successfully compiled
 * to ebpf bytecode. 
 *
 * (i)  Bounds checking : every loop has to be provably finite
 * (ii) Memory safety as every packet pointer deference must be < data end
 */

SEC("xdp")
int kernel_packet_filter(struct xdp_md *ctx) {

	/* for bounds checking we need to specify the
	 * data bounds explicitly for starting points
	 * and ending points and compare aganist them.
	 * the linear packet length is dependent on the
	 * incoming packet data length, even though it is
	 * capped by the NIC rx buffer size which is half
	 * a page (2048 bits or 4096 bits for full pages)
	 */

	void* i_pkt_data = (void *)(long) ctx->data;
	void* i_pkt_data_end = (void *)(long) ctx->data_end;
	struct ethhdr* eth = i_pkt_data;
	if ((void*)(eth + 1) > i_pkt_data_end)
		return XDP_PASS;
	if (eth->h_proto != bpf_htons(ETH_P_IP))
		return XDP_PASS;
	
	/* now we evaluate the ip header and perform bounds
	 * checking and also ip specific validations such as
	 * the version and the header length and total ip len
	 * we're focused on ipv4 so the rules are ..
	 *
	 * (i)   version must be 4
	 * (ii)  header must be < 5
	 * (iii) total length ihl * 4 must be > data end
	 *
	 * then we check if the next header which is the 
	 * TCP header is still in bounds before we switch
	 */

	struct iphdr* ip = (void *)(eth + 1);
	if ((void *)(ip + 1) > i_pkt_data_end)
		return XDP_PASS;
	if (ip->version != 4 || ip->ihl < 5)
		return XDP_DROP;

	/* we drop all icmp traffic or pings
	 * to mitigate prospective DDOS attacks
	 */
	if (ip->protocol == IPPROTO_ICMP)
		return XDP_DROP;
	
	__u32 ip_total_length = (ip->ihl * 4);
	if ((void*) ip + ip_total_length > i_pkt_data_end)
		return XDP_DROP;
	
	struct lpm_trie_key key = {
		.prefix_len = 32,
		.addr = ip->saddr
	};

	blocked_value *blocked;
	blocked = bpf_map_lookup_elem(&blocklist, &key);
	if (blocked && *blocked == 1)
		return XDP_DROP;
	
	return XDP_PASS;
}

char LICENSE[] SEC("license") = "GPL";
