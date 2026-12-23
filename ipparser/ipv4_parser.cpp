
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
