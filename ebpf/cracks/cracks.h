#ifndef CRACKS_H
#define CRACKS_H

#include <linux/types.h>

/* the berkeley packet filter generally has
 * different map types that work in sync with
 * XDP for proper data mapping and checks, one
 * of them is the longest prefix matching key
 * which is used to store the cidr block and address
 * of a corresponding ip address ...
 */
struct lpm_trie_key {
	__u32 prefix_len;
	__u32 addr;
};

/* this is the value type of the lpm_trie_key
 * and what i mean is when we try to perform 
 * operations on the blocklist of the XDP we do
 * a mapping of the ip address to the status attributed
 * to it. here the value of (1) means blocked
 * /
typedef __u8 blocked_value

#endif
