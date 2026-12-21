import Foundation
import Testing
@testable import SwiftRTC

@Test func srtpStagesSeparateAuthenticationReplayMalformedAndSourceBudgetRejections() throws {
    let key = Data(0..<32), salt = Data(repeating: 9, count: 12)
    let sender = try RTCSRTP(masterKey: key, masterSalt: salt), receiver = try RTCSRTP(masterKey: key, masterSalt: salt)
    func encrypted(_ index: UInt64, source: UInt32 = 9) throws -> Data {
        try sender.protectAudio(payload: Data([0x65, 1]), payloadType: 107, ssrc: source, timestamp: 0, index: index, marker: true)
    }
    let original = try encrypted(65535)
    #expect(try receiver.unprotectAudio(original) != nil)
    #expect(try receiver.unprotectAudio(original) == nil)
    var forged = try encrypted(65536); forged[forged.count - 1] ^= 1
    #expect(try receiver.unprotectAudio(forged) == nil)
    // Failed authentication must not consume the new ROC/index.
    #expect(try receiver.unprotectAudio(encrypted(65536))?.sequence == 65536)
    #expect(try receiver.unprotectAudio(Data([0x80, 107])) == nil)
    // A structurally truncated extension throws, and is still counted as malformed.
    var malformed = original; malformed[0] |= 0x10; malformed[12] = 0xbe; malformed[13] = 0xde; malformed[14] = 0xff; malformed[15] = 0xff
    #expect((try? receiver.unprotectAudio(malformed)) == nil)
    let beforeBudget = receiver.receiveStatistics
    #expect(beforeBudget.authenticated == 2 && beforeBudget.rejected == 4)
    #expect(beforeBudget.authenticationFailures == 1 && beforeBudget.replayDrops == 1 && beforeBudget.malformedPackets == 2)
    for source: UInt32 in 10...40 { #expect(try receiver.unprotectAudio(encrypted(1, source: source)) != nil) }
    #expect(try receiver.unprotectAudio(encrypted(1, source: 41)) == nil)
    #expect(receiver.receiveStatistics.ssrcBudgetDrops == 1 && receiver.receiveStatistics.rejected == 5)
    #expect(receiver.receiveStatistics.authenticated == 33)
}

/// A virtual 66-second stall: authentication continues but a lost reference frame
/// requires IDR recovery. Unsupported RTCP feedback must not be guessed/enabled.
@Test func lossWithoutNegotiatedPLISeparatesAuthenticatedPacketsFromDeliveredAccessUnits() throws {
    let key = Data(0..<32), salt = Data(repeating: 3, count: 12)
    let sender = try RTCSRTP(masterKey: key, masterSalt: salt), receiver = try RTCSRTP(masterKey: key, masterSalt: salt)
    let video = RTCH264Receiver(ssrc: 9, nack: false, pli: false)
    var index: UInt64 = 65533, delivered = 0, plis = 0
    func push(_ payload: Data, timestamp: UInt32, marker: Bool, now: UInt64) throws {
        let packet = try sender.protectAudio(payload: payload, payloadType: 107, ssrc: 9, timestamp: timestamp, index: index, marker: marker)
        index += 1
        video.push(try #require(try receiver.unprotectAudio(packet)), now: now)
    }
    try push(Data([0x65, 1]), timestamp: 0, marker: true, now: 0)
    delivered += video.takeReady(now: 20).count
    let fragmented = try H264AccessUnit(nalUnits: [Data([0x41]) + Data(repeating: 7, count: 3900)], timestamp: 3000)
    let fragments = try H264Packetizer.packetize(fragmented, maximumPayloadBytes: 1000)
    for (offset, fragment) in fragments.enumerated() {
        if offset == 1 { index += 1; continue } // Lost packet at the rollover boundary.
        try push(fragment.data, timestamp: 3000, marker: fragment.marker, now: 33)
    }
    delivered += video.takeReady(now: 133).count
    let before = receiver.receiveStatistics.authenticated
    for frame in 0..<2000 {
        let now = 134 + UInt64(frame) * 33
        try push(Data([0x41, 2]), timestamp: 6000 + UInt32(frame) * 3000, marker: true, now: now)
        delivered += video.takeReady(now: now + 20).count
        if video.takePLI(now: now + 20) { plis += 1 }
    }
    #expect(receiver.receiveStatistics.authenticated == before + 2000)
    #expect(receiver.receiveStatistics.authenticationFailures == 0 && receiver.receiveStatistics.replayDrops == 0)
    #expect(delivered == 1 && video.isWaitingForKeyFrame && video.droppedFrames == 1)
    #expect(video.depacketizationFailures == 0 && plis == 0 && video.bufferedPackets == 0)
    try push(Data([0x65, 3]), timestamp: 6_006_000, marker: true, now: 66_200)
    delivered += video.takeReady(now: 66_220).count
    #expect(delivered == 2 && !video.isWaitingForKeyFrame)
    #expect(video.nextDeadline == nil)
}

@Test func malformedH264IncrementsDepacketizationFailuresAndWaitsForRecovery() throws {
    let receiver = RTCH264Receiver(ssrc: 9, nack: true, pli: true)
    receiver.push(.init(payload: Data([0x65, 1]), timestamp: 0, sequence: 65535, ssrc: 9, payloadType: 107, marker: true), now: 0)
    #expect(receiver.takeReady(now: 20).count == 1)
    // An orphan FU-A end is authenticated RTP but cannot be an H.264 access unit.
    receiver.push(.init(payload: Data([0x7c, 0x45, 1]), timestamp: 3000, sequence: 65536, ssrc: 9, payloadType: 107, marker: true), now: 33)
    #expect(receiver.takeReady(now: 53).isEmpty)
    #expect(receiver.depacketizationFailures == 1 && receiver.droppedFrames == 1 && receiver.isWaitingForKeyFrame)
    #expect(receiver.takePLI(now: 53))
    #expect(!receiver.takePLI(now: 54))
    receiver.push(.init(payload: Data([0x65, 2]), timestamp: 6000, sequence: 65537, ssrc: 9, payloadType: 107, marker: true), now: 66)
    #expect(receiver.takeReady(now: 86).count == 1)
    #expect(receiver.depacketizationFailures == 1 && !receiver.isWaitingForKeyFrame)
}

@Test func publicReceiveStageDiagnosticsStartAtZero() throws {
    let session = try NativeRTCSession(configuration: .init(videoEnabled: true, dataChannelEnabled: false))
    let value = session.diagnostics
    #expect(value.incomingRTPAuthenticated == 0 && value.srtpRejectedPackets == 0)
    #expect(value.srtpAuthenticationFailures == 0 && value.srtpReplayDrops == 0 && value.srtpMalformedPackets == 0 && value.srtpSSRCBudgetDrops == 0)
    #expect(value.incomingVideoRTPPackets == 0 && value.incomingVideoAccessUnits == 0)
    #expect(value.h264DepacketizationFailures == 0 && value.h264DroppedFrames == 0 && value.h264WaitingForKeyFrame == 0)
    #expect(value.videoPLISent == 0 && value.incomingVideoPLIEnabledStreams == 0 && value.incomingVideoNACKEnabledStreams == 0)
}

@Test func recoveredIDRArrivingBeforeFeedbackClearsObsoletePLIRequest() throws {
    let receiver = RTCH264Receiver(ssrc: 9, nack: true, pli: true)
    receiver.push(.init(payload: Data([0x65, 1]), timestamp: 0, sequence: 1, ssrc: 9, payloadType: 107, marker: true), now: 0)
    #expect(receiver.takeReady(now: 20).count == 1)
    receiver.push(.init(payload: Data([0x7c, 0x45, 1]), timestamp: 3000, sequence: 2, ssrc: 9, payloadType: 107, marker: true), now: 33)
    #expect(receiver.takeReady(now: 53).isEmpty)
    // A natural IDR can arrive before the coordinator drains the pending feedback.
    receiver.push(.init(payload: Data([0x65, 2]), timestamp: 6000, sequence: 3, ssrc: 9, payloadType: 107, marker: true), now: 66)
    #expect(receiver.takeReady(now: 86).count == 1)
    #expect(!receiver.takePLI(now: 86))
    #expect(receiver.nextDeadline == nil)
}
