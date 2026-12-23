// Fuzzes the SRTCP receive path: rtcp_internal::handle_incoming_packet with SRTCP enabled, which checks the
// packet size, verifies the authentication tag and decrypts before parsing the compound RTCP packet.
// Byte 0 picks the key size and the null cipher; keys are fixed. A fresh object is built per input.
#include "rtcp_internal.hh"
#include "rtp.hh"
#include "socketfactory.hh"
#include "srtp/srtcp.hh"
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
    if (size < 2)
        return -1;  // selector byte + a non-empty packet
    int flags = RCE_SRTP | RCE_SRTP_KMNGMNT_USER | RCE_RTCP | RCE_SRTP_AUTHENTICATE_RTP;
    if (data[0] & 1) flags |= RCE_SRTP_NULL_CIPHER;
    if ((data[0] >> 1) % 3 == 1) flags |= RCE_SRTP_KEYSIZE_192;
    if ((data[0] >> 1) % 3 == 2) flags |= RCE_SRTP_KEYSIZE_256;
    data++; size--;

    auto srtcp = std::make_shared<uvgrtp::srtcp>();
    if (srtcp->init(uvgrtp::SRTCP, flags, kKey, kKey, kSalt, kSalt) != RTP_OK)
        return 0;

    auto ssrc = std::make_shared<std::atomic<uint32_t>>(0x12345678);
    auto remote_ssrc = std::make_shared<std::atomic<uint32_t>>(0);
    auto rtp_inst = std::make_shared<uvgrtp::rtp>(RTP_FORMAT_GENERIC, ssrc, false);
    auto sfp = std::make_shared<uvgrtp::socketfactory>();
    uvgrtp::rtcp_internal rtcp(rtp_inst, ssrc, remote_ssrc, "fuzz", sfp, srtcp, flags);

    std::vector<uint8_t> pkt(data, data + size);
    uvgrtp::frame::rtp_frame *out = nullptr;
    (void)rtcp.handle_incoming_packet(nullptr, flags, pkt.data(), pkt.size(), &out);
    return 0;
}
