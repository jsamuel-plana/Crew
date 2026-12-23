
#include "ipv4_parser.hpp"

template <typename T>
requires std::integral<T>
T read_endianness(std::span<std::uint8_t> buf) {
	T val{};
	std::memcpy(&val, buf.data(), buf.size());
	if (std::endian::native == std::endian::little)
		val = std::byteswap(val);
	return val;
}

