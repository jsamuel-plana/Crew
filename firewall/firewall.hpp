#include <cstdint>
#include <string>
#include <optional>
#include <vector>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <stdexcept>

enum class Action { Allow, Drop };
enum class Protocol { TCP, UDP, ICMP, Other };

inline std::uint32_t ipaddr_to_32_bits(const std::string& address) {
	in_addr addr;
	if (inet_pton(AF_INET, address.c_str(), &addr) != 1)
		throw std::invalid_argument("bad ip address");
	return ntohl(addr.s_addr);
}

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
	std::string reason;
};


class FirewallEngine {
	public:
		explicit FirewallEngine(Action action = Action::Drop) {
			default_action =  action;
		}

		void add_rule(FirewallRule rule){
			rules.push_back(rule);
		}
			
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
