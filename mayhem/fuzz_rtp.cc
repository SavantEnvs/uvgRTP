// Fuzzes uvgrtp::rtp::packet_handler: the RTP header, CSRC list and header-extension parser that every
// received datagram goes through (upstream fix 5b283afd49: out-of-bounds read on a bad extension length).
// The first input byte selects the payload format (any value is valid); the rest is the datagram.
#include "rtp.hh"
#include "uvgrtp/frame.hh"

#include <atomic>
#include <cstdint>
#include <cstring>
#include <memory>
#include <vector>

static const rtp_format_t kFormats[] = {
    RTP_FORMAT_GENERIC, RTP_FORMAT_OPUS, RTP_FORMAT_H264, RTP_FORMAT_H265, RTP_FORMAT_H266,
};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 1)
        return -1;  // the first byte is the format selector
    rtp_format_t fmt = kFormats[data[0] % (sizeof(kFormats) / sizeof(kFormats[0]))];
    bool ipv6 = (data[0] & 0x80) != 0;
    data++; size--;

    uvgrtp::rtp rtp_inst(fmt, std::make_shared<std::atomic<uint32_t>>(0x12345678), ipv6);

    // packet_handler works in place and may modify the buffer, so give it its own copy
    std::vector<uint8_t> pkt(data, data + size);
    uvgrtp::frame::rtp_frame *out = nullptr;
    rtp_error_t ret = rtp_inst.packet_handler(nullptr, 0, pkt.data(), pkt.size(), &out);
    if (ret == RTP_PKT_MODIFIED && out != nullptr)
        (void)uvgrtp::frame::dealloc_frame(out);
    return 0;
}
