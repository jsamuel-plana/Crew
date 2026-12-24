#include <cstdint>
#include <span>
#include <expected>
#include <system_error>
#include <string_view>

enum class IPError {
	InvalidBufferLength,
	InvalidChecksum,
	BadIPTotalLength,
	InvalidIPVersion,
	InvalidHeader,
	BufferTooShort,
};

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

bool verify_header_checksum(std::span<std::uint8_t> header);
std::expected<IPPacket, IPError> parse_ipv4(std::span<std::uint8_t> buf, bool vchksum = true);

constexpr std::string_view to_string(IPError error) noexcept {
	switch(error){
		case IPError::InvalidBufferLength : return "invalid buffer length";
		case IPError::InvalidChecksum : return "invalid checksum";
		case IPError::BadIPTotalLength : return "bad ip total length";
		case IPError::InvalidIPVersion : return "invalid ip version";
		case IPError::InvalidHeader : return "invalid header";
		case IPError::BufferTooShort : return "buffer too short";
	}

	return "unknown error";
}
