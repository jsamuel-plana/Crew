#include <cracks.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <unistd.h>
#include <string.h>
#include <arpa/inet.h>
#include <net/if.h>
#include <bpf/bpf.h>
#include <linux/if.h>
#include <sys/ioctl.h>

#define PIN_PATH "/sys/fs/bpf/crack_blocklist"

typedef struct {
	
	__uint(type, BPF_MAPT_TYPE_LPM_TRIE_KEY);
	__uint(max_entries, 2048);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	
	__type(key, lpm_trie_key);
	__type(value, blocked_value);
} blocklist SEC(".maps");

/* firewalls follow a certain architecture which
 * implies an action that must be taken and a protocol
 * whose data can be permitted through the network generally
 * so we declare those basic structures as enums now .. 
 */
enum Action { ALLOW, DROP };
enum Protocol { TCP, UDP, OTHER };

/* we have to convert incoming ip address to a 32bit
 * address which the operating system and hardware can
 * understand and perform operations on. the inet_pton
 * converts a string to a network representation of same
 * value and then we do a ntohl for the source address
 */
static inline int parse_ipv4_header(const char* ip_address, uint32_t* ip){
	struct in_addr addr;
	if (inet_pton(AF_INET, ip_address, &addr) != 1)
		return (-1);
	*ip = ntohl(addr.s_addr);
	return 0;
}

/* now for this implementation, i really do not need 
 * a network and mask for this because of course i'm using
 * the eXpress data path attach hook via ebpf for this, but
 * i will simulate how this is supposed to work in general
 *
 * (i)  network : proper ip representation
 * (ii) mask which is the cidr block rep
 */
typedef struct {
	uint32_t network;
	uint32_t address;
} ip_network_t;

/* here we try to parse the cidr block subnets
 * and use it for fast bitwise operation and also
 * for network grouping to ensure that a particular
 * packet belongs to a network
 */
static int parse_cidr_block_subnet(const char* cidr_block, ip_network_t* out){
	if (!cidr_block || !out) return  -1;
	char cidr[INET_ADDRSTRLEN + 5];
	if (strlen(cidr_block) >= sizeof(cidr))
		return (-1);
	strcpy(cidr, cidr_block);
	const char *slash = strchr(cidr, '/');
	if (!slash) return  -1;
	uint32_t ip_len = slash - cidr;
	if (ip_len == 0 || ip_len > 15)
		return -1;
	char ip_buf[16];
	memcpy(ip_buf, cidr, ip_len);
	ip_buf[ip_len] = '\0';
	uint32_t ip;
	if (parse_ipv4_header(ip_buf, &ip) != 0)
		return -1;
	char* end_ptr = NULL;
	const char* prefix_str = slash + 1;
	if (*prefix_str == '\0') return -1;

	long prefix = strtol(prefix_str, &end_ptr, 10);
	if (*end_ptr != '\0' || prefix < 0 || prefix > 32)
		return -1;
	uint32_t mask = prefix == 0 ? 0u : 0xffffffffu << (32 - prefix);
	out->network = ip & mask;
	out->address = mask;
       	return 0;	
}

/* earlier before we parsed cidr block subnet
 * in this function we need to implement the cidr
 * when we run it through the lpm_trie_key and eval
 * the results and prepare to use it in our impl ..
 * some of the tasks we'll do would be 
 *
 * (i)  parse cidr subnet
 * (ii) add ip to blocklist
 * (ii) remove ip from list
 */

static int parse_cidr_lpm_trie_map(const char* cidr_blk, struct lpm_trie_key* key){
	if (!cidr_blk || !key) return -1;
	char cidr[INET_ADDRSTRLEN + 5];
	if (strlen(cidr_blk) >= sizeof(cidr)) return -1;
	strcpy(cidr, cidr_blk);
	const char* slash = strchr(cidr, '/');
	if (!slash) return -1;
	size_t ip_len = slash - cidr;
	if (ip_len == 0 || ip_len > 15)
		return -1;
	char ip_buf[16];
	memcpy(ip_buf, cidr, ip_len);
	ip_buf[ip_len] = '\0';
	uint32_t ip;
	if (parse_ipv4_header(ip_buf, &ip) != 0)
		return -1;
	char* end_ptr = NULL;
	const char* prefix_str = slash + 1;
	if (*prefix_str == '\0') return -1;
	long prefix = strtol(prefix_str, &end_ptr, 10);
	if (*end_ptr != '\0' || prefix < 0 || prefix > 32)
		return -1;
	uint32_t mask = prefix == 0 ? 0u : 0xffffffffu << (32 - prefix);
	key->prefix_len = (__u32) prefix;
	key->addr = htonl(ip & mask);
	return 0;
}

int open_blocklist(void){
	int blockfile = bpf_obj_get(PIN_PATH);
	if (blockfile < 0) return -1;
	return blockfile;
}

static int add_ip_to_blocklist(const char* input){
	
	struct lpm_trie_key key = {};
	blocked_value value = 1;
	if (parse_cidr_lpm_trie_map(input, &key) != 0) return -1;
	int result = bpf_map_update_elem(blocklist, &key, &value, BPF_ANY);
	if (result != 0 ){
		perror("failed to add ip to blocklist");
		close(blocklist);
		return -1;
	}
	printf("ip added to the blocklist");
	close(blocklist);
	return 0;
}

static int remove_ip_from_blocklist(const char* input) {
	struct lpm_trie_key key = {};
	if (parse_cidr_lpm_trie_map(input, &key) != 0){
		perror("failed to parse cidr subnet");
		return -1;
	}

	int result = bpf_map_delete_elem(blocklist, &key);
	if (result != 0){
		perror("failed to remove ip from blocklist");
		close(blocklist);
		return -1;
	}

	printf("ip successfully removed from the blocklist \n");
	close(blocklist);
	return 0;
}
