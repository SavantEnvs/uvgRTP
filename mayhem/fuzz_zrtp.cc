// Fuzzes ZRTP message handling (RFC 6189), the unauthenticated key-agreement messages a peer sends in the
// media stream. Byte 0 selects the entry point, the rest is the datagram:
//   0..3  hello / commit / dh_kxchng / confirm ::parse_msg(msg, zrtp_session_t&, len) on a zero-initialised
//         session, as zrtp.cc calls them once a message is validated;
//   4..255 uvgrtp::zrtp::packet_handler, the real receive entry: preamble, length-field, minimum-size and CRC
//         checks (upstream fixes 6c065dfebe, 0e8936d255) and the per-type length rules for all message types
//         (this is also the only path for Hello ACK, Conf2ACK, Error, Relay, Ping...; confack::parse_msg reads
//         nothing from the input, it only copies from the socket receiver).
// A fresh session / zrtp object is built per input, so no state carries over.
// The ZRTP CRC and length field cannot be guessed by a fuzzer, so LLVMFuzzerCustomMutator repairs them in
// mutated packet_handler inputs (most of the time); the harness itself never rewrites the input.
#include "crypto.hh"
#include "zrtp.hh"
#include "zrtp/commit.hh"
#include "zrtp/confirm.hh"
#include "zrtp/defines.hh"
#include "zrtp/dh_kxchng.hh"
#include "zrtp/hello.hh"
#include "zrtp/zrtp_message.hh"

#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <vector>

using namespace uvgrtp;
using namespace uvgrtp::zrtp_msg;
using zrtp_start = uvgrtp::zrtp_msg::zrtp_msg;  // the namespace and the struct share a name

// weak: only the libFuzzer runtime defines it, the -standalone reproducer has no mutator call
extern "C" size_t LLVMFuzzerMutate(uint8_t *data, size_t size, size_t max_size) __attribute__((weak));

static void free_session(zrtp_session_t &s)
{
    delete[] (uint8_t *)s.r_msg.hello.second;
    delete[] (uint8_t *)s.r_msg.commit.second;
    delete[] (uint8_t *)s.r_msg.dh.second;
    delete[] (uint8_t *)s.l_msg.hello.second;
    delete[] (uint8_t *)s.l_msg.commit.second;
    delete[] (uint8_t *)s.l_msg.dh.second;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 1)
        return -1;
    const unsigned sel = data[0];
    // exact-size heap copy so ASan sees any read past the datagram
    std::vector<uint8_t> pkt(data + 1, data + size);
    const size_t len = pkt.size();

    if (sel < 4) {
        // parse_msg reads a whole fixed-size struct from the pointer; zrtp.cc only calls it after
        // zrtp_msg_valid(packet, size, sizeof(struct)) accepted the datagram, so that is the contract.
        zrtp_session_t session;
        rtp_error_t ret = RTP_OK;
        switch (sel) {
        case 0: {
            if (len < sizeof(zrtp_hello)) return -1;
            hello m(session);
            ret = m.parse_msg((zrtp_hello *)pkt.data(), session, len);
            break;
        }
        case 1: {
            if (len < sizeof(zrtp_commit)) return -1;
            commit m(session);
            ret = m.parse_msg((zrtp_commit *)pkt.data(), session, len);
            break;
        }
        case 2: {
            if (len < sizeof(zrtp_dh)) return -1;
            dh_key_exchange m((struct zrtp_dh *)nullptr);  // cheap ctor: parse_msg only reads the input
            ret = m.parse_msg((zrtp_dh *)pkt.data(), session, len);
            break;
        }
        default: {
            if (len < sizeof(zrtp_confirm)) return -1;
            confirm m(session, 1);
            ret = m.parse_msg((zrtp_confirm *)pkt.data(), session);
            break;
        }
        }
        (void)ret;
        free_session(session);
        return 0;
    }

    uvgrtp::zrtp z;
    frame::rtp_frame *out = nullptr;
    (void)z.packet_handler(nullptr, 0, pkt.data(), len, &out);
    return 0;
}

extern "C" size_t LLVMFuzzerCustomMutator(uint8_t *data, size_t size, size_t max_size, unsigned int seed)
{
    if (!LLVMFuzzerMutate)
        return size;
    size = LLVMFuzzerMutate(data, size, max_size);
    // only packet_handler inputs (selector >= 4) carry a checked length field and CRC
    const size_t hdr = sizeof(zrtp_start);
    if (size < 1 + hdr + sizeof(uint32_t) || data[0] < 4)
        return size;
    uint8_t *pkt = data + 1;
    const size_t len = size - 1;
    // keep ~1/4 of the inputs unrepaired so the bad-length and bad-CRC rejections stay covered
    if ((seed & 3) == 0)
        return size;
    // length field: packet size = (length + 1) * 4 + sizeof(zrtp_header)
    if (len >= sizeof(zrtp_header) + 4 && ((len - sizeof(zrtp_header)) % 4) == 0) {
        uint16_t l = uvgrtp::zrtp_msg::zrtp_message::packet_to_header_len(len);
        memcpy(pkt + sizeof(zrtp_header) + sizeof(uint16_t), &l, sizeof(l));  // after header + preamble
    }
    uint32_t crc = uvgrtp::crypto::crc32::calculate_crc32(pkt, len - sizeof(uint32_t));
    memcpy(pkt + len - sizeof(uint32_t), &crc, sizeof(crc));
    return size;
}
