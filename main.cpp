#include "bth_parser.hpp"

#include <cstdint>
#include <cstdio>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

namespace {

// The pcap file's OWN headers use the byte order of the machine that wrote
// the file. The magic number tells us whether we must swap.
uint32_t swap32(uint32_t v) {
    return ((v & 0x000000FFu) << 24) | ((v & 0x0000FF00u) << 8) |
           ((v & 0x00FF0000u) >> 8)  | ((v & 0xFF000000u) >> 24);
}

// Read 4 bytes from the stream as a uint32_t (assembled little-endian,
// explicitly, so this works the same on any host).
bool read_u32_le(std::istream& in, uint32_t& out) {
    uint8_t b[4];
    if (!in.read(reinterpret_cast<char*>(b), 4)) return false;
    out = (uint32_t(b[3]) << 24) | (uint32_t(b[2]) << 16) |
          (uint32_t(b[1]) << 8)  |  uint32_t(b[0]);
    return true;
}

std::string ip_to_string(uint32_t ip) {
    char buf[16];
    std::snprintf(buf, sizeof(buf), "%u.%u.%u.%u",
                  (ip >> 24) & 0xFF, (ip >> 16) & 0xFF, (ip >> 8) & 0xFF, ip & 0xFF);
    return buf;
}

constexpr uint32_t PCAP_MAGIC         = 0xA1B2C3D4u;
constexpr uint32_t PCAP_MAGIC_SWAPPED = 0xD4C3B2A1u;
constexpr uint32_t MAX_FRAME_LEN      = 262144;  // sanity cap against corrupt files

}  // namespace

int main(int argc, char** argv) {
    if (argc != 2) {
        std::cerr << "Usage: " << argv[0] << " <path_to_pcap>\n";
        return 1;
    }

    std::ifstream in(argv[1], std::ios::binary);
    if (!in) {
        std::cerr << "Error: cannot open " << argv[1] << "\n";
        return 1;
    }

    // ---- 24-byte global header ----
    uint32_t magic = 0;
    if (!read_u32_le(in, magic)) {
        std::cerr << "Error: file too short for a pcap header\n";
        return 1;
    }
    bool need_swap;
    if (magic == PCAP_MAGIC)              need_swap = false;
    else if (magic == PCAP_MAGIC_SWAPPED) need_swap = true;
    else {
        std::cerr << "Error: not a classic .pcap file (bad magic number)\n";
        return 1;
    }
    in.ignore(20);  // skip version, timezone, sigfigs, snaplen, linktype
    if (!in) {
        std::cerr << "Error: truncated pcap global header\n";
        return 1;
    }

    size_t total = 0, valid = 0, skipped = 0;

    // ---- loop over records: 16-byte record header + packet bytes ----
    std::vector<uint8_t> frame;
    while (true) {
        uint32_t ts_sec, ts_usec, incl_len, orig_len;
        if (!read_u32_le(in, ts_sec)) break;  // clean end of file
        if (!read_u32_le(in, ts_usec) || !read_u32_le(in, incl_len) ||
            !read_u32_le(in, orig_len)) {
            std::cerr << "Warning: truncated record header, stopping\n";
            break;
        }
        if (need_swap) incl_len = swap32(incl_len);
        if (incl_len > MAX_FRAME_LEN) {
            std::cerr << "Warning: implausible frame length, stopping\n";
            break;
        }

        frame.resize(incl_len);
        if (incl_len > 0 &&
            !in.read(reinterpret_cast<char*>(frame.data()), incl_len)) {
            std::cerr << "Warning: truncated packet data, stopping\n";
            break;
        }
        ++total;

        auto hdr = parse_rocev2(frame.data(), frame.size());
        if (!hdr) {
            ++skipped;
            continue;
        }
        ++valid;
        std::printf("%-15s -> %-15s  ECN=%-5s  OpCode=0x%02X  P_Key=0x%04X  "
                    "DestQP=%u  PSN=%u\n",
                    ip_to_string(hdr->src_ip).c_str(),
                    ip_to_string(hdr->dst_ip).c_str(),
                    hdr->ecn_ce ? "CE" : "no-CE",
                    unsigned(hdr->opcode), unsigned(hdr->pkey),
                    hdr->dest_qp, hdr->psn);
    }

    std::printf("\nSummary\n-------\n");
    std::printf("Total frames read     : %zu\n", total);
    std::printf("Valid RoCEv2 packets  : %zu\n", valid);
    std::printf("Skipped/malformed     : %zu\n", skipped);
    return 0;
}
