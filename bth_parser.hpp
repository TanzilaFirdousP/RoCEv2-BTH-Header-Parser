#ifndef BTH_PARSER_HPP
#define BTH_PARSER_HPP

#include <cstddef>
#include <cstdint>
#include <optional>

// Fields we extract from a RoCEv2 packet.
struct RoCEv2Header {
    uint32_t src_ip;   // host order: 0x0A000001 means 10.0.0.1
    uint32_t dst_ip;
    bool     ecn_ce;   // true if IPv4 ECN bits == 0b11 (Congestion Experienced)
    uint8_t  opcode;
    uint16_t pkey;
    uint32_t dest_qp;  // 24-bit value stored in a uint32_t
    uint32_t psn;      // 24-bit value stored in a uint32_t
};

// Returns the parsed header, or std::nullopt if the frame is not a valid
// IPv4/UDP(4791) RoCEv2 packet or is too short to read safely.
std::optional<RoCEv2Header> parse_rocev2(const uint8_t* frame, size_t len);

#endif
