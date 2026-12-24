
#include "ipv4_parser.hpp"
#include <bit>
#include <concepts>
#include <cstring>

template <typename T>
requires std::integral<T>
std::expected<T, IPError> read_endianness(std::span<std::uint8_t> buf, size_t offset) {
	if (offset > buf.size() || buf.size() - offset < sizeof(T))
		return std::unexpected(IPError::InvalidBufferLength);
	T val{};
	std::memcpy(&val, buf.data() + offset, sizeof(T));
	if constexpr (std::endian::native == std::endian::little)
		val = std::byteswap(val);
	return val;
}

bool verify_header_checksum(std::span<std::uint8_t> header) {
	std::uint32_t sum = 0;
	for (size_t i = 0; i + 1 < header.size(); i += 2){
		auto word = read_endianness<uint16_t>(header, i);
		if (!word) return false;
		sum += *word;
	}
	while (sum >> 16)
		sum = (sum & 0xffff) + (sum >> 16);
	return static_cast<uint16_t>(~sum) == 0;
}

std::expected<IPPacket, IPError> parse_ipv4(std::span<std::uint8_t> buf, bool vchksum) {
	if (buf.size() < 20) return std::unexpected(IPError::BufferTooShort);
	
	IPPacket pkt{};
	pkt.version = (buf[0] >> 4) & 0x0f;
	pkt.ihl = buf[0] & 0x0f;

	if (pkt.version != 4)
		return std::unexpected(IPError::InvalidIPVersion);
	if (pkt.ihl < 5) return std::unexpected(IPError::InvalidHeader);
	const size_t ip_header_length = static_cast<uint8_t>(pkt.ihl * 4);
	if (buf.size() < ip_header_length)
		return std::unexpected(IPError::InvalidBufferLength);

	if (vchksum && !verify_header_checksum(buf.subspan(0, ip_header_length)))
		return std::unexpected(IPError::InvalidChecksum);
	pkt.dscp = (buf[1] >> 2) & 0x3f;
	pkt.ecn = buf[1] & 0x03;

	auto total_length =  read_endianness<std::uint16_t>(buf, 2);
	if (!total_length) 
		return std::unexpected(total_length.error());
	pkt.total_length = *total_length;

	if (buf.size() < pkt.total_length)
		return std::unexpected(IPError::BadIPTotalLength);
	if (pkt.total_length < ip_header_length)
		return std::unexpected(IPError::BadIPTotalLength);
	
	auto identification = read_endianness<std::uint16_t>(buf, 4);
	if (!identification)
		return std::unexpected(identification.error());
	pkt.identification = *identification;

	auto flags_frags = read_endianness<std::uint16_t>(buf, 6);
	if (!flags_frags)
		return std::unexpected(flags_frags.error());
	pkt.flags = (*flags_frags >> 13) & 0x07;
	pkt.fragment_offset = *flags_frags & 0x1fff;

	pkt.ttl = buf[8];
	pkt.protocol = buf[9];

	auto header_checksum = read_endianness<std::uint16_t>(buf, 10);
	if (!header_checksum)
		return std::unexpected(header_checksum.error());
	pkt.header_checksum = *header_checksum;

	auto src_ip = read_endianness<std::uint32_t>(buf, 12);
	if (!src_ip) return std::unexpected(src_ip.error());
	pkt.src_ip = *src_ip;

	auto dst_ip = read_endianness<std::uint32_t>(buf, 16);
	if (!dst_ip) return std::unexpected(dst_ip.error());
	pkt.dst_ip = *dst_ip;

	if (ip_header_length > 20) pkt.options = buf.subspan(20, ip_header_length - 20);
	pkt.payload = buf.subspan(ip_header_length, pkt.total_length - ip_header_length);

	return pkt;
}
