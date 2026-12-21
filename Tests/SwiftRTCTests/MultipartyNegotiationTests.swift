import Foundation
import Testing
@testable import SwiftRTC

@Test func sevenPartyOfferPreservesOneSenderAndSixDistinctReceiveOnlySections() throws {
    let session = try NativeRTCSession(configuration: .init(videoEnabled: true, dataChannelEnabled: false, additionalReceiveVideoSections: 6))
    let offer = try session.makeOffer()
    #expect(offer.contains("a=group:BUNDLE 0 1 2 3 4 5 6 7\r\n"))
    #expect(offer.components(separatedBy: "m=video ").count - 1 == 7)
    #expect(offer.components(separatedBy: "a=recvonly\r\n").count - 1 == 6)
    let videoSections = offer.components(separatedBy: "m=video ").dropFirst()
    #expect(videoSections.dropFirst().allSatisfy { !$0.contains("a=ssrc:") })
    #expect(offer.components(separatedBy: "a=ssrc:").count - 1 == 4)
    #expect(throws: SwiftRTCError.self) { try NativeRTCSession(configuration: .init(additionalReceiveVideoSections: 20)) }
}

@Test func declaredReceiveSSRCsDemultiplexSeveralVideosWithoutMIDAndRejectAmbiguity() throws {
    let offer = try RTCSDP.offer(ufrag: "remote12", password: String(repeating: "p", count: 24), fingerprint: Data(repeating: 0xaa, count: 32),
        ssrc: 123, videoSSRC: 456, dataChannelEnabled: false, additionalReceiveVideoSections: 6)
    var answer = offer.replacingOccurrences(of: "a=setup:actpass", with: "a=setup:passive")
        .replacingOccurrences(of: "a=recvonly", with: "a=sendonly")
    for mid in 1...7 { answer = answer.replacingOccurrences(of: "a=mid:\(mid)\r\n", with: "a=mid:\(mid)\r\na=x-ssrc-range:\(1000 * mid)-\(1000 * mid + 99)\r\n") }
    answer += "a=candidate:1 1 UDP 1234 127.0.0.1 18776 typ host\r\n"
    let parsed = try RTCSDP(answer: answer, dataChannelOffered: false)
    for mid in 1...7 {
        let packet = RTCSRTP.Audio(payload: Data([0x65,1]), timestamp: 0, sequence: 1, ssrc: UInt32(1000 * mid), payloadType: 107)
        #expect(parsed.incomingVideo(for: packet)?.mid == String(mid))
    }
    let unknown = RTCSRTP.Audio(payload: Data([0x65,1]), timestamp: 0, sequence: 1, ssrc: 99, payloadType: 107)
    #expect(parsed.incomingVideo(for: unknown) == nil)
    let overlapping = try RTCSDP(answer: answer.replacingOccurrences(of: "2000-2099", with: "1000-1099"), dataChannelOffered: false)
    var packet = RTCSRTP.Audio(payload: Data([0x65]), timestamp: 0, sequence: 1, ssrc: 1000, payloadType: 107)
    #expect(overlapping.incomingVideo(for: packet) == nil)
    packet.extensions[1] = Data("2".utf8)
    #expect(overlapping.incomingVideo(for: packet)?.mid == "2")
    #expect(parsed.incomingVideo(for: packet) == nil)
}

@Test func twentyLogicalVideoSectionsRemainBounded() throws {
    let offer = try RTCSDP.offer(ufrag: "abcdefgh", password: "abcdefghijklmnopqrstuvwx", fingerprint: Data(repeating: 1, count: 32), ssrc: 10, videoSSRC: 20, dataChannelEnabled: false, additionalReceiveVideoSections: 19)
    #expect(offer.components(separatedBy: "m=video ").count - 1 == 20)
    #expect(throws: (any Error).self) {
        try RTCSDP.offer(ufrag: "abcdefgh", password: "abcdefghijklmnopqrstuvwx", fingerprint: Data(repeating: 1, count: 32), ssrc: 10, videoSSRC: 20, dataChannelEnabled: false, additionalReceiveVideoSections: 20)
    }
}

@Test func capturedSeventeenCameraOfferHasSixUniqueSenders() throws {
    let session = try NativeRTCSession(configuration: .init(videoEnabled: true, dataChannelEnabled: false,
        additionalReceiveVideoSections: 16, additionalSendReceiveVideoSections: 5))
    let offer = try session.makeOffer()
    let sections = offer.components(separatedBy: "m=video ").dropFirst()
    #expect(sections.count == 17)
    var ids: Set<UInt32> = []
    for (index, section) in sections.enumerated() {
        let lines = section.components(separatedBy: "\r\n")
        #expect(lines.contains(index < 6 ? "a=sendrecv" : "a=recvonly"))
        if index < 6 {
            let line = try #require(lines.first { $0.hasPrefix("a=ssrc:") && $0.contains(" cname:") })
            let raw = try #require(line.dropFirst(7).split(separator: " ").first)
            let id = try #require(UInt32(raw))
            #expect(id > 1)
            #expect(ids.insert(id).inserted)
        } else {
            #expect(!lines.contains { $0.hasPrefix("a=ssrc:") || $0.hasPrefix("a=ssrc-group:") })
        }
    }
    #expect(throws: SwiftRTCError.self) { try NativeRTCSession(configuration: .init(additionalReceiveVideoSections: 4, additionalSendReceiveVideoSections: 5)) }
    #expect(throws: SwiftRTCError.self) { try NativeRTCSession(configuration: .init(additionalReceiveVideoSections: 16, additionalSendReceiveVideoSections: 6)) }
    var answer = offer.replacingOccurrences(of: "a=setup:actpass", with: "a=setup:passive")
        .replacingOccurrences(of: "a=recvonly", with: "a=sendonly")
    answer += "a=candidate:1 1 UDP 1234 127.0.0.1 18776 typ host\r\n"
    let parsed = try RTCSDP(answer: answer, dataChannelOffered: false)
    #expect(parsed.videos.count == 17)
    #expect(parsed.videos.first?.mid == "1")
    #expect(parsed.videos.filter(\.canReceive).count == 17)
    _ = try session.applyAnswer(answer)
    #expect(session.negotiatedVideo?.canSend == true)
    let rejectedPrimary = try NativeRTCSession(configuration: .init(videoEnabled: true, dataChannelEnabled: false,
        additionalReceiveVideoSections: 16, additionalSendReceiveVideoSections: 5))
    var parts = answer.components(separatedBy: "m=video ")
    parts[1] = parts[1].replacingOccurrences(of: "9 UDP/TLS/RTP/SAVPF", with: "0 UDP/TLS/RTP/SAVPF")
    _ = try rejectedPrimary.applyAnswer(parts.joined(separator: "m=video "))
    #expect(rejectedPrimary.negotiatedVideo?.canSend == false)
    #expect(rejectedPrimary.negotiatedVideo?.canReceive == true)
}
