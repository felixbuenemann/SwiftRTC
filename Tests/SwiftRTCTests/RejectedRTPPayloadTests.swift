import Foundation
import Testing
@testable import SwiftRTC

/// Exercises the selected-route SRTP/dispatch seam with fixture keys; no sockets,
/// DTLS service, media components or devices are involved.
private final class RejectedPayloadFixture {
    let engine: SwiftRTCEngine
    let sender: RTCSRTP
    let receiver: RTCSRTP
    init(video: Bool = true) throws {
        engine = try SwiftRTCEngine(videoEnabled: video, dataChannelEnabled: false, receiveVideoRTX: true)
        let offer = try RTCSDP.offer(ufrag: "remote12", password: String(repeating: "p", count: 24),
            fingerprint: Data(repeating: 0xaa, count: 32), ssrc: 12, videoSSRC: video ? 1000 : nil,
            dataChannelEnabled: false, receiveVideoRTX: true)
        let answer = offer.replacingOccurrences(of: "a=setup:actpass", with: "a=setup:passive")
            .replacingOccurrences(of: "a=mid:1\r\n", with: "a=mid:1\r\na=x-ssrc-range:1000-1099\r\na=ssrc-group:FID 1000 1050\r\n")
            + "a=candidate:1 1 UDP 1234 127.0.0.1 18776 typ host\r\n"
        _ = try engine.applyAnswer(answer)
        let key = Data(0..<32), salt = Data(repeating: 7, count: 12)
        sender = try RTCSRTP(masterKey: key, masterSalt: salt)
        receiver = try RTCSRTP(masterKey: key, masterSalt: salt)
    }
    func packet(_ pt: UInt8, sequence: UInt64, source: UInt32 = 1000,
                payload: Data = Data([0x65, 1]), mid: String = "1", marker: Bool = false,
                contributors: [UInt32] = []) throws -> Data {
        try sender.protectAudio(payload: payload, payloadType: pt, ssrc: source, timestamp: 90000,
            index: sequence, marker: marker, extensions: RTCSRTP.HeaderExtensions([1: Data(mid.utf8)]),
            contributingSources: contributors)
    }
    func receive(_ packet: Data, now: UInt64 = 1) throws {
        try engine.receiveMediaRTP(packet, using: receiver, now: now)
    }
}

@Test func activeAudioUsesOnlyAuthenticatedAcceptedPrimaryOpusContributors() throws {
    let f = try RejectedPayloadFixture()
    let opus = Data([0xf8, 0xff, 0xfe])
    func updates(at now: UInt64) throws -> [[UInt32]] {
        try f.engine.tick(now: now)
        return f.engine.takeEvents().compactMap {
            if case .audioContributors(let sources) = $0 { return sources }
            return nil
        }
    }

    try f.receive(f.packet(107, sequence: 1, contributors: [999]))
    try f.receive(f.packet(111, sequence: 1, source: 12, payload: Data(), contributors: [998]))
    var forged = try f.packet(111, sequence: 2, source: 12, payload: opus, contributors: [997])
    forged[12] ^= 1 // Modify the CSRC in SRTP's authenticated header.
    try f.receive(forged)
    #expect(try updates(at: 1).isEmpty)

    let original = try f.packet(111, sequence: 2, source: 12, payload: opus, contributors: [300, 300, 0])
    try f.receive(original, now: 10)
    #expect(try updates(at: 10) == [[300]])
    try f.receive(f.packet(111, sequence: 1, source: 13, payload: opus, contributors: [996]), now: 50)
    try f.receive(f.packet(97, sequence: 3, source: 12, payload: Data([111]) + opus, contributors: [200, 300]), now: 100)
    #expect(try updates(at: 209).isEmpty)
    #expect(try updates(at: 210) == [[300, 200]])
    try f.receive(original, now: 800) // Replay must not extend 300's speaking state.
    try f.receive(f.packet(111, sequence: 4, source: 12, payload: opus, contributors: [200]), now: 800)
    #expect(try updates(at: 910) == [[200]])
    #expect(try updates(at: 1710) == [[]])
    #expect(try updates(at: 2000).isEmpty)
}

@Test func rejectedPayloadHistogramSeparatesUnknownPTFromAcceptedAudioREDAndVideo() throws {
    let f = try RejectedPayloadFixture()
    let initial = f.engine.diagnostics.rejectedAuthenticatedRTPByPayloadType
    #expect(initial.count == 128 && initial.allSatisfy { $0 == 0 })
    try f.receive(f.packet(111, sequence: 1, source: 12, payload: Data([0xf8, 0xff, 0xfe])))
    try f.receive(f.packet(97, sequence: 2, source: 12, payload: Data([111, 0xf8, 0xff, 0xfe])))
    try f.receive(f.packet(107, sequence: 1))
    // Invalid H.264 is accepted by dispatch, then rejected by the receiver: not
    // an authenticated routing rejection. The payload histogram must stay zero.
    try f.receive(f.packet(107, sequence: 2, payload: Data()))
    for pt: UInt8 in [0, 119, 127] { try f.receive(f.packet(pt, sequence: UInt64(pt) + 1, source: 9)) }
    let counts = f.engine.diagnostics.rejectedAuthenticatedRTPByPayloadType
    #expect(counts.count == 128 && counts.reduce(0, +) == 3)
    #expect(counts[0] == 1 && counts[119] == 1 && counts[127] == 1)
    #expect(counts[111] == 0 && counts[97] == 0 && counts[107] == 0 && counts[99] == 0)
    #expect(f.engine.diagnostics.incomingOpusMonoPackets == 2 && f.engine.diagnostics.incomingVideoRTPPackets == 2)
    #expect(f.receiver.receiveStatistics.authenticated == 7 && f.receiver.receiveStatistics.rejected == 0)
    try f.receive(f.packet(119, sequence: 129, source: 9))
    #expect(counts[119] == 1 && initial[119] == 0)
    #expect(f.engine.diagnostics.rejectedAuthenticatedRTPByPayloadType[119] == 2)
}

@Test func rejectedPayloadHistogramCountsUnroutableVideoAndLateRTXWithoutCountingValidRepair() throws {
    let f = try RejectedPayloadFixture()
    try f.receive(f.packet(107, sequence: 1))
    try f.receive(f.packet(107, sequence: 3, marker: true))
    try f.receive(f.packet(99, sequence: 1, source: 1050, payload: Data([0, 2, 0x65, 2])))
    #expect(f.engine.diagnostics.incomingVideoRTPPackets == 3)
    #expect(f.engine.diagnostics.rejectedAuthenticatedRTPByPayloadType.reduce(0, +) == 0)
    // Already repaired and wrong MID are both routing failures of PT99; neither
    // tells us whether the original media is audible or a video frame is valid.
    try f.receive(f.packet(99, sequence: 2, source: 1050, payload: Data([0, 2, 0x65, 2])))
    try f.receive(f.packet(99, sequence: 3, source: 1050, payload: Data([0, 2, 0x65, 2]), mid: "2"))
    try f.receive(f.packet(107, sequence: 1, source: 2000))
    try f.receive(f.packet(97, sequence: 1, source: 13, payload: Data([0xff])))
    let counts = f.engine.diagnostics.rejectedAuthenticatedRTPByPayloadType
    #expect(counts[99] == 2 && counts[107] == 1 && counts[97] == 1 && counts.reduce(0, +) == 4)
    #expect(f.engine.diagnostics.rejectedRTP == 4 && f.receiver.receiveStatistics.rejected == 0)
}

@Test func rejectedPayloadHistogramExcludesSRTPAuthenticationReplayAndMalformedFailures() throws {
    let f = try RejectedPayloadFixture()
    let packet = try f.packet(119, sequence: 1)
    var forged = packet; forged[forged.count - 1] ^= 1
    try f.receive(forged)
    try f.receive(Data([0x80, 119]))
    #expect(f.engine.diagnostics.rejectedAuthenticatedRTPByPayloadType.reduce(0, +) == 0)
    try f.receive(packet)
    try f.receive(packet)
    let counts = f.engine.diagnostics.rejectedAuthenticatedRTPByPayloadType
    #expect(counts[119] == 1 && counts.reduce(0, +) == 1)
    #expect(f.receiver.receiveStatistics.authenticated == 1 && f.receiver.receiveStatistics.rejected == 3)
    #expect(f.receiver.receiveStatistics.authenticationFailures == 1 && f.receiver.receiveStatistics.replayDrops == 1 && f.receiver.receiveStatistics.malformedPackets == 1)
    // Preserve the historical aggregate: this includes the three SRTP failures.
    #expect(f.engine.diagnostics.rejectedRTP == 4)
}

@Test func rejectedPayloadHistogramStillClassifiesParsedPacketsWhenVideoIsDisabled() throws {
    let f = try RejectedPayloadFixture(video: false)
    try f.receive(f.packet(111, sequence: 1, source: 12, payload: Data([0xf8, 0xff, 0xfe])))
    try f.receive(f.packet(107, sequence: 1))
    let counts = f.engine.diagnostics.rejectedAuthenticatedRTPByPayloadType
    #expect(counts[111] == 0 && counts[107] == 1 && counts.reduce(0, +) == 1)
}
