#include <cstdint>


struct IPHeader {

	std::uint8_t version;
	std::uint8_t ihl;
	std::uint8_t dscp;
	std::uint8_t ecn;
	std::uint16_t total_length;

	std::uint16_t identification;
	std::uint8_t flags;
	std::uint16_t fragment_offset;

	std::uint8_t ttl;
	std::uint8_t protocol;
	std::uint16_t header_checksum;

	std::uint32_t src_ip;
	std::uint32_t dst_ip;

	std::span<std::uint8_t> options;
	std::span<std::uint8_t> payload;
};
