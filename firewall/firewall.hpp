#include <cstdint>
#include <string>
#include <string_view>
#include <optional>
#include <vector>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <stdexcept>

enum class Action { Allow, Drop };
enum class Protocol { TCP, UDP, ICMP, Other };

/* ip addresses are basically strings but the host OS
 * needs the strings converted to bits for computation
 * so we convert the ip addresses sent by the packets to
 * 32 bits integers ..
 */
inline std::uint32_t ipaddr_to_32_bits(const std::string& address) {
	in_addr addr;
	if (inet_pton(AF_INET, address.c_str(), &addr) != 1)
		throw std::invalid_argument("bad ip address");
	return ntohl(addr.s_addr);
}


/* each valid ip address comes with a cidr subnet mask
 * and we need to convert that to a binary network address
 * and a subnet mask so that a firewall can compare aganist
 * incoming packet headers in nano seconds
 *
 * (i)  group thousands of ip in one rule
 * (ii) fast bitwise matching (ip & mask == network ip)
 */
struct IPNetwork {
	std::uint32_t network;
	std::uint32_t mask;

	static IPNetwork parse_subnet(const std::string& cidr) {
		const auto slash = cidr.find('/');
		if (slash == std::string::npos)
			throw std::invalid_argument("missing cidr prefix");
		const auto ip = ipaddr_to_32_bits(cidr.substr(0, slash));
		const auto prefix = std::stoi(cidr.substr(slash + 1));
		if (prefix < 0 || prefix > 32)
			throw std::invalid_argument("invalid cidr prefix");
		const auto mask = prefix == 0 ? 0u : (0xffffffffu <<(32 - prefix));
		
		/* we run a specific check here which is a
		 * fast bitwise matching that checks if a 
		 * packet belongs to a network using hardware
		 * bitwise operation ...
		 */
		return { ip & mask, mask };
	}

	bool contains(std::uint32_t ip) noexcept {
		return (ip & mask) == network;
	}
};

struct PacketMetadata {
	std::uint32_t src_ip;
	std::uint32_t dst_ip;

	Protocol protocol{Protocol::Other};

	std::optional<std::uint16_t> src_port;
	std::optional<std::uint16_t> dst_port;

	std::uint32_t packet_size;
};


struct FirewallRule {
	int id;
	Action action{Action::Drop};

	std::optional<IPNetwork> src_network;
	std::optional<IPNetwork> dst_network;

	std::optional<Protocol> protocol;
	std::optional<std::uint16_t> dst_port;

	bool enabled{true};

	/* firewall rule evaluation logic that matches
	 * and scans current packet meta data information
	 * with an incoming packet meta data generally ...
	 */
	bool matches(const PacketMetadata& packet) {
		if (!enabled) return false;
		if (src_network && !src_network->contains(packet.src_ip))
			return false;
		if (dst_network && !dst_network->contains(packet.dst_ip))
			return false;
		if (protocol && *protocol != packet.protocol)
			return false;
		if (dst_port){
			if (!packet.dst_port || *dst_port != *packet.dst_port)
				return false;
		}
		return true;
	}
};


struct FirewallResult {
	Action action;
	int matched_rule_id;
	std::string_view reason;
};


class FirewallEngine {
	public:
		explicit FirewallEngine(Action action = Action::Drop) {
			default_action =  action;
		}
		
		/* the firewall rules use a vector because
		 * our firewall engine could apparently have 
		 * multiple rules guarding our system or our
		 * kernel systems to mitigate threats
		 */
		void add_rule(FirewallRule rule){
			rules.push_back(rule);
		}


		/* evaluate the firewall rules to see if the current
		 * packet metadata incoming to the kernel match our
		 * rules then we either match or use the default action
		 * and then match the rules for the firewall rule evaluation
		 */	
		FirewallResult evaluate(const PacketMetadata& packet) {
			for (auto& rule: rules){
				if (rule.matches(packet))
					return  { rule.action, rule.id, "matched successfully"};
			}

			return { default_action, -1, "no matching, default policy applied" };
		}

	private:
		Action default_action;
		std::vector<FirewallRule> rules;
};
