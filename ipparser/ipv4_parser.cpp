
#include "ipv4_parser.hpp"

template <typename T>
requires std::integral<T>
T read_endianness(std::span<std::uint8_t> buf, size_t offset) {
	T val{};
	std::memcpy(&val, buf.data() + offset, sizeof(T));
	if constexpr (std::endian::native == std::endian::little)
		val = std::byteswap(val);
	return val;
}

bool verify_header_checksum(std::span<std::uint8_t> header) {
	uint32_t sum = 0;
	for (size_t i  = 0; i + 1 < header.size(); i + 2)
		sum += read_endianness<uint8_t>(header, i);
	while (sum >> 16)
		sum = (sum & 0xffff) + sum >> 16;
	return static_cast<uin16_t>(~sum) == 0;
}

std::expected<IPPacket, IPError> parse_ipv4(std::span<std::uint8_t> buf, bool vchksum = true) {
	if (buf.size() < 20) return std::unexpected(IPError::BufferTooShort);
	
	IPPacket pkt;
	pkt.version = (buf[0] >> 4) & 0x0f;
	pkt.ihl = buf[0] & 0x0f;

	if (pkt.version != 4)
		return std::unexpected(IPError::InvalidIPVersion);
	if (pkt.ihl < 5) return std::unexpected(IPError::InvalidHeaderLength);
	const size_t ip_header_length = static_cast<uint8_t>(pkt.ihl * 4);
	if (buf.size() < ip_header_length)
		return std::unexpected(IPError::InvalidBufferLength);

	if (vchksum && verify_header_checksum(ip_header_length))
		return std::unexpected(IPError::Invalidchecksum);
	pkt.dscp = (buf[1] >> 2) & 0x3f;
	pkt.ecn = buf[1] & 0x03;

	pkt.total_length =  read_endianness(buf, 2);
	if (buf.size() < pkt.total_length)
		return std::unexpected(IPError::BadIPTotalLength);
	if (pkt.total_length < ip_header_length)
		return std::unexpected(IPError::BadIPTotalLength);
	
	pkt.identification = read_endianness(buf, 4);
	
	const uint16_t flags_frags = read_endianness(buf, 6);
	pkt.flags = (flags_frags >> 13) & 0x07;
	pkt.fragment_offset = flags_frags & 0x1fff;

	pkt.ttl = buf[8];
	pkt.protocol = buf[9];

	pkt.header_checksum = read_endianess(buf, 10);
	pkt.src_ip = {buf[12], buf[13], buf[14], buf[15]};
	pkt.dst_ip = {buf[16], buf[17], buf[18], buf[19]};

	if (pkt.ip_header_length < 20) pkt.options = buf.subspan(20, ip_header_length - 20);
	pkt.payload = buf.subspan(ip_header_length, total_length - ip_header_length);

	return pkt;
}
