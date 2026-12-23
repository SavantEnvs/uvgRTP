// Fuzzes the H.264/H.265/H.266 RTP depacketizers (aggregation packets, fragmentation units, NAL parsing,
// access-unit reassembly) through the same call chain reception_flow runs for each received datagram:
// rtp::packet_handler -> h26x::packet_handler -> h26x::frame_getter.
// Input: byte 0 selects the codec; the rest is a sequence of datagrams, each [1-byte length][bytes],
// so fragments of one access unit can arrive in order, out of order, duplicated or lost.
#include "formats/h264.hh"
#include "formats/h265.hh"
#include "formats/h266.hh"
#include "rtp.hh"
#include "uvgrtp/frame.hh"

#include <atomic>
#include <cstdint>
#include <memory>
#include <vector>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 1)
        return -1;  // the first byte is the codec selector
    const uint8_t sel = data[0] % 3;
    data++; size--;

    rtp_format_t fmt = sel == 0 ? RTP_FORMAT_H264 : sel == 1 ? RTP_FORMAT_H265 : RTP_FORMAT_H266;
    auto ssrc = std::make_shared<std::atomic<uint32_t>>(0x12345678);
    auto rtp_inst = std::make_shared<uvgrtp::rtp>(fmt, ssrc, false);

    std::shared_ptr<uvgrtp::formats::h26x> h;
    if (sel == 0)
        h = std::make_shared<uvgrtp::formats::h264>(nullptr, rtp_inst, 0);
    else if (sel == 1)
        h = std::make_shared<uvgrtp::formats::h265>(nullptr, rtp_inst, 0);
    else
        h = std::make_shared<uvgrtp::formats::h266>(nullptr, rtp_inst, 0);

    size_t pos = 0;
    while (pos < size) {
        size_t len = data[pos++];
        if (len > size - pos)
            len = size - pos;
        std::vector<uint8_t> pkt(data + pos, data + pos + len);
        pos += len;

        uvgrtp::frame::rtp_frame *frame = nullptr;
        rtp_error_t ret = rtp_inst->packet_handler(nullptr, 0, pkt.data(), pkt.size(), &frame);
        if (ret != RTP_PKT_MODIFIED || frame == nullptr)
            continue;

        ret = h->packet_handler(nullptr, 0, pkt.data(), pkt.size(), &frame);
        if (ret == RTP_PKT_READY && frame) {
            (void)uvgrtp::frame::dealloc_frame(frame);
        } else if (ret == RTP_MULTIPLE_PKTS_READY) {
            while (h->frame_getter(&frame) == RTP_PKT_READY)
                (void)uvgrtp::frame::dealloc_frame(frame);
        }
    }
    return 0;
}
