// Fuzzes the SRTP receive path: rtp::packet_handler parses the datagram, then srtp::recv_packet_handler
// checks its size, verifies the authentication tag and decrypts the payload (upstream fix 767b3bbcd3).
// Byte 0 picks the configuration (key size, authentication on/off, null cipher); keys are fixed.
#include "srtp/srtp.hh"
#include "rtp.hh"
#include "uvgrtp/frame.hh"

#include <atomic>
#include <cstdint>
#include <memory>
#include <vector>

static uint8_t kKey[32] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
                           17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32};
static uint8_t kSalt[14] = {41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52, 53, 54};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 1)
        return -1;  // the first byte is the configuration selector
    int flags = RCE_SRTP | RCE_SRTP_KMNGMNT_USER;
    if (data[0] & 1) flags |= RCE_SRTP_AUTHENTICATE_RTP;
    if (data[0] & 2) flags |= RCE_SRTP_NULL_CIPHER;
    if ((data[0] >> 2) % 3 == 1) flags |= RCE_SRTP_KEYSIZE_192;
    if ((data[0] >> 2) % 3 == 2) flags |= RCE_SRTP_KEYSIZE_256;
    data++; size--;

    uvgrtp::srtp srtp(flags);
    if (srtp.init(uvgrtp::SRTP, flags, kKey, kKey, kSalt, kSalt) != RTP_OK)
        return 0;

    uvgrtp::rtp rtp_inst(RTP_FORMAT_GENERIC, std::make_shared<std::atomic<uint32_t>>(0x12345678), false);
    std::vector<uint8_t> pkt(data, data + size);
    uvgrtp::frame::rtp_frame *frame = nullptr;
    if (rtp_inst.packet_handler(nullptr, 0, pkt.data(), pkt.size(), &frame) != RTP_PKT_MODIFIED || !frame)
        return 0;

    (void)srtp.recv_packet_handler(&srtp, flags, pkt.data(), pkt.size(), &frame);
    if (frame)
        (void)uvgrtp::frame::dealloc_frame(frame);
    return 0;
}
