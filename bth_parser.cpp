#include "bth_parser.hpp"

namespace {

// Build numbers from big-endian (network order) bytes using explicit shifts.
// Casting each byte to an unsigned type BEFORE shifting avoids sign surprises.
uint16_t be16(const uint8_t* p) {
    return static_cast<uint16_t>((uint16_t(p[0]) << 8) | p[1]);
}

uint32_t be24(const uint8_t* p) {
    return (uint32_t(p[0]) << 16) | (uint32_t(p[1]) << 8) | uint32_t(p[2]);
}

uint32_t be32(const uint8_t* p) {
    return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) |
           (uint32_t(p[2]) << 8)  |  uint32_t(p[3]);
}

constexpr size_t   ETH_LEN       = 14;
constexpr size_t   IPV4_MIN_LEN  = 20;
constexpr size_t   UDP_LEN       = 8;
constexpr size_t   BTH_LEN       = 12;
constexpr uint16_t ETHERTYPE_IPV4 = 0x0800;
constexpr uint8_t  PROTO_UDP     = 17;
constexpr uint16_t ROCEV2_PORT   = 4791;  // 0x12B7

}  // namespace

std::optional<RoCEv2Header> parse_rocev2(const uint8_t* frame, size_t len) {
    if (frame == nullptr) return std::nullopt;

    // --- Ethernet: need 14 bytes before reading EtherType (bytes 12-13) ---
    if (len < ETH_LEN) return std::nullopt;
    if (be16(frame + 12) != ETHERTYPE_IPV4) return std::nullopt;

    // --- IPv4: need the fixed 20 bytes before reading IHL / protocol / IPs ---
    if (len < ETH_LEN + IPV4_MIN_LEN) return std::nullopt;
    const uint8_t* ip = frame + ETH_LEN;

    if ((ip[0] >> 4) != 4) return std::nullopt;           // version must be 4
    size_t ihl_bytes = size_t(ip[0] & 0x0F) * 4;          // IHL is in 4-byte words
    if (ihl_bytes < IPV4_MIN_LEN) return std::nullopt;    // malformed header length
    if (ip[9] != PROTO_UDP) return std::nullopt;          // frame byte 23

    // --- UDP + BTH: make sure every byte we will touch exists ---
    size_t udp_off = ETH_LEN + ihl_bytes;
    size_t bth_off = udp_off + UDP_LEN;
    if (len < bth_off + BTH_LEN) return std::nullopt;

    const uint8_t* udp = frame + udp_off;
    if (be16(udp + 2) != ROCEV2_PORT) return std::nullopt;  // destination port

    const uint8_t* bth = frame + bth_off;

    RoCEv2Header h;
    h.src_ip  = be32(ip + 12);
    h.dst_ip  = be32(ip + 16);
    h.ecn_ce  = (ip[1] & 0x03) == 0x03;
    h.opcode  = bth[0];
    h.pkey    = be16(bth + 2);
    h.dest_qp = be24(bth + 5);
    h.psn     = be24(bth + 9);
    return h;
}
