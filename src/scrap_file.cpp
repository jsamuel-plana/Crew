#include <vpn>
#include <ip_parser>
#include <firewall>


#include <span>
#include <atomic>
#include <array>
#include <cstdint>
#include <cstring>
#include <string>
#include <cerrno>
#include <unistd.h>

constexpr size_t KEthHeaderLen = 14;
constexpr size_t KMaxPacket = 65535;

std::atomic<int> k_running{true};

/* kill the current running operation
 * when a corresponding is sent either due
 * to a SWI or the users input on the process
 */
void on_signal(int){
	k_running = false;
}

/* when the packet sends protocol information
 * from the source, that information comes in form
 * of an integer probably < 8 bits so we find a way
 * to convert that value into a more structural type
 * we have in our firewall protocol logic
 */
Protocol to_protocol(std::uint8_t protocol) {
	switch(protocol){
		case 1:	return Protocol::ICMP;
		case 6: return Protocol::TCP;
		case 17:return Protocol::UDP;
		default:return Protocol::Other
	}
}

/* takes data from the IPPacket structure
 * which is owned by the ipparser for the ipv4 structure
 * and then converts it into a structure owned by the firewall
 * engine which would be used for firewall evaluation
 */
PacketMetadata to_meta(const IPPacket& pkt) {
	PacketMetadata meta{};
	meta.src_ip = pkt.src_ip;
	meta.dst_ip = pkt.dst_ip;
	meta.protocol = to_protocol(pkt.protocol);

	const bool first_pkt_fragment = pkt.fragment_offset == 0;
	if (first_pkt_fragment
		&& (meta.protocol == Protocol::TCP || meta.protocol == Protocol::UDP)
		&& pkt.payload.size() >= 4) {
		meta.src_port = static_cast<std::uint16_t>(pkt.payload[0] << 8) | pkt.payload[1];
		meta.dst_port = static_cast<std::uint16_t>(pkt.payload[2] << 8) | pkt.payload[3];
	}
	
	return meta;
}

int main(int argc, char* argv[]){
	std::signal(SIGINT, on_signal);
	std::signal(SIGTERM, on_signal);

	/* let's follow the analogy of the entire operation
	 * and how the flow is supposed to be as per theory
	 * 
	 * (i)   packets arrive the NIC
	 * (ii)  we parse the packet data (ipv4)
	 * (iii) run firewall evaluation rule aganist it
	 * (iv)  file safe ? we capture necessary data
	 */

	DeviceConfig config; 
	config.name = "tun0";
	config.mode = Device_mode::TUN;
	config.max_trans_unit = 1500;
	config.non_blocking = true;

	auto create_device = TDevice::create(config);
	if (!create_device){	
		std::cerr << create_device.error() << std::endl;
		return (-1);
	}

	TDevice device = std::move(*created);
	if (auto setup = device.setup(true); !setup){
		std::cerr << "failed to spin up tun0 device" << std::endl;
		return (-1);
	}

}
