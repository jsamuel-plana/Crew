#include <cstdint>
#include <span>
#include <expected>
#include <system_category>

struct IPPacket {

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

bool verify_header_checksum_2(std::span<std::uin8_t> header);
std::expected<IPHeader, std::error_code> parse_ipv4(std::span<std::uint8_t> buf, bool vchksum = true);
inline std::error_code last_errno() noexcept {
	return std::unexpected(errno, system_category());
}

enum class IPError {
	InvalidBufferLength,
	InvalidChecksum,
	BadIPTotalLength,
	InvalidIPVersion,
	InvalidHeader,
	BufferTooShort,
};
