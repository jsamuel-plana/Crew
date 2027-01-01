#include "vpn.hpp"
#include <cstring>

std::error_code last_errno() noexcept {
	return std::error_code(errno,std::system_category());
}

TDevice::TDevice(int fd, std::string name):
	Tfd(fd), TName(name) {}

TDevice::~TDevice() noexcept {
	if (Tfd >= 0) ::close(Tfd);
}

TDevice::TDevice(TDevice&& other) noexcept:
	Tfd(std::exchange(other.Tfd, -1)),
	TName(std::move(other.TName)) {}

TDevice& TDevice::operator=(TDevice&& other) noexcept {
	if (this != &other){
		if (Tfd >= 0) ::close(Tfd);
		Tfd = std::exchange(other.Tfd, -1);
		TName = std::move(other.TName);
	}
	return *this;
}

std::expected<TDevice, std::error_code> TDevice::create(const DeviceConfig& config) {
	int flags = O_RDWR | O_CLOEXEC;
	if (config.non_blocking)
		flags |= O_NONBLOCK;
	int fd = ::open("/dev/net/tun", flags);
	if (fd < 0) return std::unexpected(last_errno());

	struct ifreq ifr = {0};
	ifr.ifr_flags = (config.mode == Device_mode::TUN ? IFF_TUN : IFF_TAP);

	if (config.multi_queue)
		ifr.ifr_flags |= IFF_MULTI_QUEUE;

	if (!config.name.empty()){
		if (config.name.size() >= IFNAMSIZ){
			::close(fd);
			return std::unexpected(std::make_error_code(std::errc::invalid_argument));
		}
		std::memcpy(ifr.ifr_name, config.name.data(), config.name.size());
	}

	if (::ioctl(fd, TUNSETIFF, &ifr) < 0){
		::close(fd);
		return std::unexpected(last_errno());
	}

	TDevice dev(fd, ifr.ifr_name);
	if (auto res = dev.setmtu(config.max_trans_unit); !res)
		return std::unexpected(res.error());
	return dev;
}

std::expected<std::size_t, std::error_code> TDevice::read(std::span<std::uint8_t> buf){
	ssize_t read_N = ::read(Tfd, buf.data(), buf.size());
	if (read_N < 0) return std::unexpected(last_errno());
	return static_cast<size_t>(read_N);
}

std::expected<std::size_t, std::error_code> TDevice::write(std::span<std::uint8_t> buf){
	ssize_t write_N = ::write(Tfd, buf.data(), buf.size());
	if (write_N < 0) return std::unexpected(last_errno());
	return static_cast<size_t>(write_N);
}

std::expected<void, std::error_code> TDevice::setup(bool up){
	int sock = ::socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	if (sock <= 0) return std::unexpected(last_errno());
	struct ifreq ifr = {0};
	strncpy(ifr.ifr_name, TName.c_str(), IFNAMSIZ - 1);
	if (::ioctl(sock, SIOCGIFFLAGS, &ifr) < 0) {
		auto err = last_errno();
		::close(sock);
		return std::unexpected(err);
	}
	if (up) ifr.ifr_flags |= IFF_UP ;
	if (::ioctl(sock, SIOCSIFFLAGS, &ifr) < 0 ){
		auto err = last_errno();
		::close(sock);
		return std::unexpected(err);
	}
	::close(sock);
	return {};
}

std::expected<void, std::error_code> TDevice::setmtu(int mtu){
	int sock = ::socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	if (sock <= 0) return std::unexpected(last_errno());
	struct ifreq ifr = {0};
	strncpy(ifr.ifr_name, TName.c_str(), IFNAMSIZ - 1);
	if (::ioctl(sock, SIOCGIFMTU, &ifr) < 0){
		auto err = last_errno();
		::close(sock);
		return std::unexpected(err);
	}
	ifr.ifr_mtu = mtu;
	if (::ioctl(sock, SIOCSIFMTU, &ifr) < 0){
		auto err = last_errno();
		::close(sock);
		return std::unexpected(err);
	}
	::close(sock);
	return {};
}
