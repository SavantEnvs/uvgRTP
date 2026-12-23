// Fuzzes uvgrtp::rtcp_internal::handle_incoming_packet: the receive path of every RTCP datagram
// (compound packet walk, SR/RR/SDES/BYE/APP/feedback parsing; upstream fixes 15b41e973c, 7b0e1bc94a).
// A fresh RTCP object is built per input so no state carries over between inputs.
#include "rtcp_internal.hh"
#include "rtp.hh"
#include "socketfactory.hh"
#include "uvgrtp/frame.hh"

#include <atomic>
#include <cstdint>
#include <memory>
#include <vector>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size == 0)
        return -1;  // handle_incoming_packet's contract: a non-empty buffer

    auto ssrc = std::make_shared<std::atomic<uint32_t>>(0x12345678);
    auto remote_ssrc = std::make_shared<std::atomic<uint32_t>>(0);
    auto rtp_inst = std::make_shared<uvgrtp::rtp>(RTP_FORMAT_GENERIC, ssrc, false);
    auto sfp = std::make_shared<uvgrtp::socketfactory>();
    uvgrtp::rtcp_internal rtcp(rtp_inst, ssrc, remote_ssrc, "fuzz", sfp, RCE_RTCP);

    std::vector<uint8_t> pkt(data, data + size);
    uvgrtp::frame::rtp_frame *out = nullptr;
    (void)rtcp.handle_incoming_packet(nullptr, 0, pkt.data(), pkt.size(), &out);
    return 0;
}
