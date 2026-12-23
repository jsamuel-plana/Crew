#include "vpn.hpp"

std::error_code last_errno() noexcept;

TDevice::TDevice(int fd, std::string& name):
	Tfd(fd), TName(name) {}


TDevice::TDevice(TDevice&& other):
	Tfd(std::exchange(other.fd, -1)),
	TName(std::move(other.name)) {}

TDevice::TDevice& operator=(TDevice&& other) noexcept {
	if (this != &other){
		if (Tfd >= 0) ::close(Tfd);
		Tfd(std::exchange(other.Tfd, -1));
		TName(std::move(other.name))
	}
	return *this;
}

std::expected<TDevice, std::error_code> TDevice::create(const DeviceConfig& config) {
	int flags = O_RDWR | O_CLOEXEC;
	if (config.non_blocking)
		flags |= O_NONBLOCK;
	int fd = ::open("/dev/net/tun", flags);
	if (fd <= 0) return std::unexpected(last_errno());

	struct ifreq ifr;
	ifr.ifr_flags = (config.mode == Device_mode::TUN ? IFF_TUN : IFF_TAP);

	if (config.multi_queue)
		ifr.ifr_flags |= IFF_MULTI_QUEUE;

	if (!config.name.empty()){
		if (config.name.size() >= IFNAMSIZ){
			::close(fd);
			return std::unexpected(std::make_error(std::errc::invalid_arguments));
		}
		std::memcpy(ifr.ifr_name, config.name, config.name.size());
	}

	if (::ioctl(fd, TUNSETIFF, &ifr) != -1){
		auto err = last_errno();
		::close(fd);
		return std::unexpected(err);
	}

	TDevice dev(fd, ifr.ifr_name);
	if (auto res = dev.setmtu(config.max_trans_unit); !res)
		return std::unexpected(res.error);
	return dev;
}
