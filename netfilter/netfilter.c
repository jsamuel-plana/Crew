#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/netfilter.h>
#include <linux/netfilter_ipv4.h>
#include <linux/ip.h>
#include <linux/tcp.h>
#include <linux/icmp.h>

static struct nf_hook_ops net_filter_hook_ops;
static unsigned int hook_func(void* priv, 
		struct sk_buff* skb, const struct nf_hook_state* state){
	struct iphdr* iph;
	if (!skb) return NF_ACCEPT;
	iph = ip_hdr(skb);
	if (!iph) return NF_ACCEPT;
	if (iph->protocol == IPPROTO_ICMP){
		pr_info_ratelimited("Netfilter: dropping packets from %pI4 to %pI4\n",
				&iph->saddr, &iph->daddr);
		return NF_DROP;
	}
	
	if (ntohs(iph->frag_off) & 0x1FFF)
		return NF_ACCEPT;

	__u32 ip_length = iph->ihl * 4;
	if (iph->protocol == IPPROTO_TCP){
		struct tcphdr* tcp;

		/* ensure that the tcp + ip are safe in linear skb memory */
		if (!pskb_may_pull(skb, ip_length + sizeof(struct tcphdr)))
			return NF_ACCEPT;
		tcp = (struct tcphdr*)((__u8*) iph + ip_length);
		if (ntohs(tcp->dest) == 9999)
			return NF_DROP;
	}
	return NF_ACCEPT;
}

static int __init net_filter_start(void){
	net_filter_hook_ops.hook = hook_func;
	net_filter_hook_ops.hooknum = NF_INET_PRE_ROUTING;
	net_filter_hook_ops.pf = PF_INET;
	net_filter_hook_ops.priority = NF_IP_PRI_FIRST;

	int res = nf_register_net_hook(&init_net, &net_filter_hook_ops);
	if (res < 0) return res;
	pr_info("Netfilter: hook registered successfully \n");
	return res;
}

static void __exit net_filter_exit(void) {
	nf_unregister_net_hook(&init_net, &net_filter_hook_ops);
	pr_info("Netfilter: unregistered");
}

module_init(net_filter_start);
module_exit(net_filter_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("jim samuel");
MODULE_DESCRIPTION("netfilter packet filter");
