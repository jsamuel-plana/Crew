#include "vpn.hpp"
#include "ipv4_parser.hpp"
#include "firewall.hpp"

#include <array>
#include <atomic>
#include <cerrno>
#include <csignal>
#include <cstdint>
#include <iostream>
#include <poll.h>
#include <span>
#include <string>
#include <string_view>
#include <system_error>

namespace {

constexpr std::size_t kTunPiLen = 4;
constexpr std::size_t kEthHeaderLen = 14;
constexpr std::size_t kMaxPacket = 65535;

std::atomic<bool> g_running{true};

void on_signal(int) {
	g_running = false;
}

Protocol to_protocol(std::uint8_t protocol) {
	switch (protocol) {
		case 1: return Protocol::ICMP;
		case 6: return Protocol::TCP;
		case 17: return Protocol::UDP;
		default: return Protocol::Other;
	}
}

PacketMetadata to_metadata(const IPPacket& packet) {
	PacketMetadata meta{};
	meta.src_ip = packet.src_ip;
	meta.dst_ip = packet.dst_ip;
	meta.protocol = to_protocol(packet.protocol);
	meta.packet_size = packet.total_length;

	const bool first_fragment = packet.fragment_offset == 0;
	if (first_fragment
		&& (meta.protocol == Protocol::TCP || meta.protocol == Protocol::UDP)
		&& packet.payload.size() >= 4) {
		meta.src_port = static_cast<std::uint16_t>((packet.payload[0] << 8) | packet.payload[1]);
		meta.dst_port = static_cast<std::uint16_t>((packet.payload[2] << 8) | packet.payload[3]);
	}

	return meta;
}

std::span<std::uint8_t> packet_bytes(std::span<std::uint8_t> frame, Device_mode mode) {
	std::size_t offset = kTunPiLen;
	if (mode == Device_mode::TAP)
		offset += kEthHeaderLen;
	if (frame.size() <= offset)
		return {};
	return frame.subspan(offset);
}

}  // namespace

int main() {
	std::signal(SIGINT, on_signal);
	std::signal(SIGTERM, on_signal);

	DeviceConfig config;
	config.name = "tun0";
	config.mode = Device_mode::TUN;
	config.non_blocking = true;
	config.max_trans_unit = 1500;

	auto created = TDevice::create(config);
	if (!created) {
		std::cerr << "failed to create device: " << created.error().message() << '\n';
		return 1;
	}

	TDevice device = std::move(*created);
	if (auto up = device.setup(true); !up) {
		std::cerr << "failed to bring device up: " << up.error().message() << '\n';
		return 1;
	}

	FirewallEngine firewall{Action::Allow};
	firewall.add_rule(FirewallRule{
		.id = 1,
		.action = Action::Drop,
		.protocol = Protocol::TCP,
		.dst_port = 9999,
	});

	firewall.add_rule(FirewallRule{
                .id = 2,
                .action = Action::Drop,
                .protocol = Protocol::ICMP,
        });

	std::cout << "filtering on " << device.device_name()
		<< " (drop TCP dst port 9999 and ICMP)\n";

	std::array<std::uint8_t, kMaxPacket> buffer{};
	std::uint64_t allowed = 0;
	std::uint64_t dropped = 0;
	std::uint64_t invalid = 0;
	std::uint64_t write_failed = 0;

	while (g_running) {
		pollfd pfd{};
		pfd.fd = device.native_handle();
		pfd.events = POLLIN;

		const int ready = ::poll(&pfd, 1, 250);
		if (ready < 0) {
			if (errno == EINTR)
				continue;
			std::cerr << "poll failed: " << std::error_code(errno, std::system_category()).message() << '\n';
			return 1;
		}
		if (ready == 0 || (pfd.revents & POLLIN) == 0)
			continue;

		auto nread = device.read(buffer);
		if (!nread) {
			if (nread.error() == std::errc::resource_unavailable_try_again
				|| nread.error() == std::errc::operation_would_block)
				continue;
			std::cerr << "read failed: " << nread.error().message() << '\n';
			return 1;
		}

		auto frame = std::span<std::uint8_t>(buffer.data(), *nread);
		auto ip_bytes = packet_bytes(frame, config.mode);
		auto parsed = parse_ipv4(ip_bytes);
		if (!parsed) {
			++invalid;
			std::cout << "invalid packet: " << to_string(parsed.error()) << '\n';
			continue;
		}

		const auto result = firewall.evaluate(to_metadata(*parsed));
		if (result.action == Action::Allow) {
			++allowed;
			if (auto sent = device.write(frame) !sent)
				++write_failed;

			std::cout << "allow rule=" << result.matched_rule_id
				<< " src=" << parsed->src_ip
				<< " dst=" << parsed->dst_ip
				<< " proto=" << static_cast<int>(parsed->protocol)
				<< " size=" << parsed->total_length << '\n';
		} else {
			++dropped;
			std::cout << "drop rule=" << result.matched_rule_id
				<< " src=" << parsed->src_ip
				<< " dst=" << parsed->dst_ip
				<< " proto=" << static_cast<int>(parsed->protocol)
				<< " size=" << parsed->total_length << '\n';
		}
	}

	std::cout << "stopped allowed=" << allowed
		<< " dropped=" << dropped
		<< " invalid=" << invalid <<
	        << " write failed= << write_failed << '\n';
	return 0;
}
