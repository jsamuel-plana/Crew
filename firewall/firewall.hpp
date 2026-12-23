#include <cstdint>
#include <string>

enum class Action { Allow, Drop };
enum class Protocol { TCP, UDP, ICMP, Other };

inline std::uint32_t ipaddr_bits(const std::string& address) {
	in_addr addr;
	if (inet_pton(AF_INET, address.c_str(), &addr) != 1)
		throw std::invalid_argument("bad ip address");
	return ntohl(addr.s_addr);
}

