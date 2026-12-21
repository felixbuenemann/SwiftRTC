import Foundation
import Testing
@testable import SwiftRTC

private func rtxAnswer(fid: Bool = true, apt: Int = 107, wireMIDs: [String: String] = [:]) throws -> RTCSDP {
    let offer = try RTCSDP.offer(ufrag: "remote12", password: String(repeating: "p", count: 24), fingerprint: Data(repeating: 0xaa, count: 32), ssrc: 123, videoSSRC: 456, dataChannelEnabled: false, additionalReceiveVideoSections: 1, receiveVideoRTX: true)
    var answer = offer.replacingOccurrences(of: "a=setup:actpass", with: "a=setup:passive")
        .replacingOccurrences(of: "a=recvonly", with: "a=sendonly")
        .replacingOccurrences(of: "a=fmtp:99 apt=107", with: "a=fmtp:99 apt=\(apt)")
    for mid in 1...2 {
        let base = mid * 1000
        let attrs = "a=x-ssrc-range:\(base)-\(base + 99)\r\n" + (fid ? "a=ssrc-group:FID \(base) \(base + 50)\r\n" : "")
        answer = answer.replacingOccurrences(of: "a=mid:\(mid)\r\n", with: "a=mid:\(mid)\r\n" + attrs)
    }
    answer += "a=candidate:1 1 UDP 1234 127.0.0.1 18776 typ host\r\n"
    return try RTCSDP(answer: answer, dataChannelOffered: false, receiveVideoRTX: true, wireMIDs: wireMIDs)
}

@Test func rtxOfferIsOptInAndRequiresMatchingApt() throws {
    let plain = try NativeRTCSession(configuration: .init(dataChannelEnabled: false)).makeOffer()
    let enabled = try NativeRTCSession(configuration: .init(dataChannelEnabled: false, receiveVideoRTX: true)).makeOffer()
    #expect(!plain.contains("a=rtpmap:99 rtx/90000"))
    #expect(enabled.contains("m=video 9 UDP/TLS/RTP/SAVPF 107 99\r\n"))
    #expect(enabled.contains("a=fmtp:99 apt=107\r\n"))
    #expect(try rtxAnswer().videos.allSatisfy { $0.receiveRTXPayloadType == 99 })
    #expect(try rtxAnswer(apt: 108).videos.allSatisfy { $0.receiveRTXPayloadType == nil })
}

@Test func rtxRepairsPrimaryGapAcrossSequenceRolloverAndRejectsCrossStream() throws {
    let videos = try rtxAnswer().videos
    let first = try #require(videos.first { $0.mid == "1" })
    let second = try #require(videos.first { $0.mid == "2" })
    let a = RTCH264Receiver(ssrc: 1000, video: first), b = RTCH264Receiver(ssrc: 2000, video: second)
    let receivers: [UInt32: (RTCH264Receiver, RTCSDP.Video)] = [1000: (a, first), 2000: (b, second)]
    a.push(.init(payload: Data([0x65, 1]), timestamp: 42, sequence: 65535, ssrc: 1000, payloadType: 107), now: 1)
    a.push(.init(payload: Data([0x65, 3]), timestamp: 42, sequence: 65537, ssrc: 1000, payloadType: 107, marker: true), now: 2)
    #expect(a.reception.expected == 3 && a.reception.received == 2)
    let rtx = RTCSRTP.Audio(payload: Data([0, 0, 0x65, 2]), timestamp: 42, sequence: 9, ssrc: 1050, payloadType: 99, extensions: [1: Data("1".utf8)])
    let repaired = try #require(RTCVideoRTX.recover(rtx, videos: videos, receivers: receivers))
    #expect(repaired.sequence == 65536 && repaired.ssrc == 1000 && repaired.payloadType == 107)
    #expect(repaired.payload == Data([0x65, 2]))
    a.push(repaired, now: 3)
    #expect(a.reception.expected == 3 && a.reception.received == 3)
    #expect(a.takeReady(now: 25).count == 1)
    #expect(RTCVideoRTX.recover(rtx, videos: videos, receivers: receivers) == nil)
    let wrongMID = RTCSRTP.Audio(payload: rtx.payload, timestamp: 42, sequence: 10, ssrc: 1050, payloadType: 99, extensions: [1: Data("2".utf8)])
    #expect(RTCVideoRTX.recover(wrongMID, videos: videos, receivers: receivers) == nil)
    let short = RTCSRTP.Audio(payload: Data([0,0]), timestamp: 42, sequence: 10, ssrc: 1050, payloadType: 99)
    #expect(RTCVideoRTX.recover(short, videos: videos, receivers: receivers) == nil)
}

@Test func rtxFallbackRequiresUniqueBoundPrimaryAndRange() throws {
    let videos = try rtxAnswer(fid: false).videos
    let video = try #require(videos.first { $0.mid == "1" })
    let receiver = RTCH264Receiver(ssrc: 1000, video: video)
    receiver.push(.init(payload: Data([0x65, 1]), timestamp: 7, sequence: 1, ssrc: 1000, payloadType: 107), now: 1)
    receiver.push(.init(payload: Data([0x65, 3]), timestamp: 7, sequence: 3, ssrc: 1000, payloadType: 107), now: 2)
    let packet = RTCSRTP.Audio(payload: Data([0,2,0x65,2]), timestamp: 7, sequence: 5, ssrc: 1050, payloadType: 99, extensions: [1: Data("1".utf8)])
    #expect(RTCVideoRTX.recover(packet, videos: videos, receivers: [1000: (receiver, video)]) != nil)
    let other = RTCH264Receiver(ssrc: 1001, video: video)
    #expect(RTCVideoRTX.recover(packet, videos: videos, receivers: [1000: (receiver, video), 1001: (other, video)]) == nil)
    #expect(RTCVideoRTX.recover(packet, videos: videos, receivers: [:]) == nil)
    let noMID = RTCSRTP.Audio(payload: packet.payload, timestamp: 7, sequence: 6, ssrc: 1050, payloadType: 99)
    #expect(RTCVideoRTX.recover(noMID, videos: videos, receivers: [1000: (receiver, video)]) == nil)
}

@Test func packedMixerUsesWireMIDWithIndependentPrimaryAndRepairRanges() throws {
    let answer = try rtxAnswer(wireMIDs: ["2": "1"])
    let first = try #require(answer.videos.first { $0.mid == "1" })
    let second = try #require(answer.videos.first { $0.mid == "2" })
    var packet = RTCSRTP.Audio(payload: Data([0x65, 1]), timestamp: 7, sequence: 1, ssrc: 2000, payloadType: 107,
                              extensions: [1: Data("1".utf8)])
    #expect(answer.incomingVideo(for: packet)?.mid == "2")
    packet.extensions[1] = Data("4".utf8)
    #expect(answer.incomingVideo(for: packet) == nil)
    let a = RTCH264Receiver(ssrc: 1000, video: first), b = RTCH264Receiver(ssrc: 2000, video: second)
    let receivers: [UInt32: (RTCH264Receiver, RTCSDP.Video)] = [1000: (a, first), 2000: (b, second)]
    for (id, receiver) in [(UInt32(1000), a), (UInt32(2000), b)] {
        receiver.push(.init(payload: Data([0x65, 1]), timestamp: 7, sequence: 1, ssrc: id, payloadType: 107), now: 1)
        receiver.push(.init(payload: Data([0x65, 3]), timestamp: 7, sequence: 3, ssrc: id, payloadType: 107), now: 2)
    }
    let repair = RTCSRTP.Audio(payload: Data([0, 2, 0x65, 2]), timestamp: 7, sequence: 5, ssrc: 2050, payloadType: 99,
                              extensions: [1: Data("1".utf8)])
    #expect(RTCVideoRTX.recover(repair, videos: answer.videos, receivers: receivers)?.ssrc == 2000)
}
