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

enum class Device_mode { TUN, TAP };

struct DeviceConfig {
	std::string name;
	Device_mode mode;
	int non_blocking = true;
	int multi_queue = false;
	int max_trans_unit = 1500;
};

class TDevice {
	public:
		TDevice(const TDevice&) = delete;
		TDevice& operator=(const TDevice&) = delete;
		TDevice(TDevice&& other) noexcept;
		TDevice& operator=(TDevice&& other) noexcept;

		std::expected<TDevice, std::error_code> create(const DeviceConfig& config);
		std::expected<std::size_t, std::error_code> read(std::span<std::uint8_t> buf);
		std::expected<std::size_t, std::error_code> write(std::span<std::uint8_t> buf);

		std::expected<void, std::error_code> setup(bool up);
		std::expected<void, std::error_code> setmtu(int mtu);

		[[nodiscard]] native_handle() const noexcept { return Tfd; }
		[[nodiscard]] device_name() const noexcept { return TName; }

	private:
		TDevice(int fd, std::string name);
		int Tfd = -1;
		std::string TName;
};
