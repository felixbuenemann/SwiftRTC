import Foundation
import Testing
@testable import SwiftRTC

@Test func reducedSizeIsAnOptInVideoOfferCapability() throws {
    let legacy = try NativeRTCSession(configuration: .init(videoEnabled: true, dataChannelEnabled: false)).makeOffer()
    #expect(!legacy.contains("a=rtcp-rsize"))
    let gallery = try NativeRTCSession(configuration: .init(videoEnabled: true, dataChannelEnabled: false,
        additionalReceiveVideoSections: 9, receiveOnlySharingVideo: true, h264Profile: .high, offerReducedSizeRTCP: true)).makeOffer()
    let sections = gallery.components(separatedBy: "m=video ").dropFirst()
    #expect(sections.count == 11)
    #expect(sections.allSatisfy { $0.contains("profile-level-id=64001f") })
    #expect(sections.allSatisfy { $0.components(separatedBy: "a=rtcp-rsize\r\n").count == 2 })
    #expect(!gallery.contains("goog-remb") && !gallery.contains("transport-cc") && !gallery.contains("ccm fir"))
}

@Test func authenticatedStandaloneControlPacketsRetainSSRCTargeting() throws {
    let engine = try SwiftRTCEngine(videoEnabled: true, dataChannelEnabled: false)
    let offer = try engine.makeOffer()
    let peer = try NativeRTCSession(configuration: .init(videoEnabled: true, dataChannelEnabled: false))
    let answer = try peer.answerOffer(withCandidate(offer, port: 23456)).sdp
    _ = try engine.applyAnswer(withCandidate(answer, port: 23457))
    let sections = offer.components(separatedBy: "m=video ")
    func source(_ section: String) throws -> UInt32 {
        let line = try #require(section.components(separatedBy: "\r\n").first { $0.hasPrefix("a=ssrc:") })
        return try #require(UInt32(line.dropFirst(7).split(separator: " ")[0]))
    }
    let audio = try source(sections[0]), video = try source(sections[1])
    let sender = try RTCSRTP(masterKey: Data(repeating: 7, count: 32), masterSalt: Data(repeating: 8, count: 12))
    let receiver = try RTCSRTP(masterKey: Data(repeating: 7, count: 32), masterSalt: Data(repeating: 8, count: 12))
    func receive(_ packet: Data, now: UInt64) throws {
        let ciphertext = try sender.protectControl(packet)
        let plain = try #require(try receiver.unprotectControl(ciphertext))
        try engine.receiveControl(plain, now: now)
    }
    // A standalone SR from an unrelated source is safely accepted.
    var sr = Data([0x80, 200]); sr.rtc16(6); sr.rtc32(777); sr.append(Data(repeating: 0, count: 20))
    try receive(sr, now: 1)
    #expect(engine.takeEvents().isEmpty)
    // RR must only update the matching local sender.
    func rr(_ target: UInt32) -> Data {
        var packet = Data([0x81, 201]); packet.rtc16(7); packet.rtc32(777)
        packet.rtc32(target); packet.append(64); packet.rtc24(0); packet.append(Data(repeating: 0, count: 16)); return packet
    }
    try receive(rr(audio &+ 2), now: 2)
    #expect(engine.takeEvents().isEmpty)
    try receive(rr(audio), now: 3)
    #expect(engine.takeEvents().contains { if case .opusRemoteLoss(let fraction) = $0 { return fraction == 64 }; return false })
    func pli(_ target: UInt32) -> Data {
        var packet = Data([0x81, 206]); packet.rtc16(2); packet.rtc32(777); packet.rtc32(target); return packet
    }
    try receive(pli(video &+ 1), now: 4)
    #expect(engine.takeEvents().isEmpty)
    try receive(pli(video), now: 5)
    #expect(engine.takeEvents().contains { if case .keyFrameRequested = $0 { return true }; return false })
    // FIR is not implemented and is not advertised as a capability.
    var fir = Data([0x84, 206]); fir.rtc16(4); fir.rtc32(777); fir.rtc32(0); fir.rtc32(video); fir.rtc32(1 << 24)
    try receive(fir, now: 500)
    #expect(engine.takeEvents().isEmpty)
}
