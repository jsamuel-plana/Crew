#pragma once

#include <stdexcept>
#include <expected>
#include <system_error>
#include <span>
#include <cstdint>
#include <string>
#include <vector>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <cerrno>
#include <unistd.h>
#include <fcntl.h>
#include <utility>
#include <linux/if_tun.h>
#include <linux/if.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <linux/if_arp.h>
#include <linux/if_bridge.h>
#include <linux/if_bonding.h>

enum class Device_mode { TUN, TAP };

struct DeviceConfig {
	std::string name;
	Device_mode mode;
	bool non_blocking = true;
	bool multi_queue = false;
	int max_trans_unit = 1500;
};

class TDevice {
	public:
		TDevice(const TDevice&) = delete;
		TDevice& operator=(const TDevice&) = delete;
		TDevice(TDevice&& other) noexcept;
		TDevice& operator=(TDevice&& other) noexcept;
		~TDevice() noexcept;

		static std::expected<TDevice, std::error_code> create(const DeviceConfig& config);
		static std::expected<std::size_t, std::error_code> read(std::span<std::uint8_t> buf);
		static std::expected<std::size_t, std::error_code> write(std::span<std::uint8_t> buf);

		static std::expected<void, std::error_code> setup(bool up);
		static std::expected<void, std::error_code> setmtu(int mtu);

		[[nodiscard]] int native_handle() const noexcept { return Tfd; }
		[[nodiscard]] const std::string_view& device_name() const noexcept { return TName; }

	private:
		TDevice(int fd, std::string name);
		int Tfd = -1;
		std::string_view TName;
};
