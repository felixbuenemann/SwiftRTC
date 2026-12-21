import Foundation
import Testing
@testable import SwiftRTC

private func audio(_ sequence: UInt64, _ timestamp: UInt32) -> RTCSRTP.Audio {
    .init(payload: Data([0xf8,0xff,0xfe]), timestamp: timestamp, sequence: sequence, ssrc: 12, payloadType: 111)
}

@Test func audioReordersBeforeItsDeadlineAndDoesNotWaitForMoreSpeechAfterLoss() {
    let receiver = RTCAudioReceiver()
    receiver.push(audio(10, 0), now: 0)
    #expect(receiver.takeReady(now: 19).isEmpty)
    #expect(receiver.takeReady(now: 20).map(\.sequence) == [10])
    receiver.push(audio(12, 1920), now: 40)
    receiver.push(audio(11, 960), now: 45)
    #expect(receiver.takeReady(now: 125).map(\.sequence) == [11,12])
    #expect(receiver.skippedPackets == 0, "Reordered packets delivered on time are not playout loss")
    receiver.push(audio(14, 3840), now: 140)
    // No packet 13 or later speech is needed to release packet 14. Packet 13 is reported as lost.
    let released = receiver.takeReady(now: 170)
    #expect(released.map(\.sequence) == [13,14] && released.map(\.lost) == [true,false])
    #expect(receiver.nextDeadline == nil)
    receiver.push(audio(13, 2880), now: 180)
    #expect(receiver.takeReady(now: 200).isEmpty)
    #expect(receiver.skippedPackets == 1 && receiver.latePackets == 1)
}

@Test func nackOnlyRequestsRepairsThatCanArriveBeforePlayoutAndStopsRetrying() {
    let receiver = RTCAudioReceiver(); receiver.nackEnabled = true; receiver.roundTripMilliseconds = 20
    receiver.push(audio(65535, 0), now: 0)
    _ = receiver.takeReady(now: 20)
    receiver.push(audio(65537, 1920), now: 40)
    #expect(receiver.takeNacks(now: 40) == [0], "16-bit NACK PID across RTP rollover")
    #expect(receiver.takeNacks(now: 41).isEmpty)
    #expect(receiver.takeNacks(now: 60).isEmpty, "A second request cannot arrive before this frame's deadline")
    #expect(receiver.requestedRepairs == 1)
    #expect(receiver.takeReady(now: 100).filter { !$0.lost }.map(\.sequence) == [65537])
    #expect(receiver.nextDeadline == nil)
    let disabled = RTCAudioReceiver()
    disabled.push(audio(1,0), now: 0); disabled.push(audio(3,1920), now: 40)
    #expect(disabled.takeNacks(now: 40).isEmpty, "No NACK unless SDP negotiated it")
}

@Test func audioTimestampRolloverAndBoundedQueuesDoNotAccumulateLatency() {
    let receiver = RTCAudioReceiver()
    receiver.push(audio(1, UInt32.max - 959), now: 0)
    receiver.push(audio(2, 0), now: 20)
    #expect(receiver.takeReady(now: 100).map(\.sequence) == [1,2])
    for index in 3...50 { receiver.push(audio(UInt64(index), UInt32(index * 960)), now: UInt64(index * 20)) }
    #expect(receiver.bufferedCount <= 12)
    _ = receiver.takeReady(now: 2000)
    #expect(receiver.bufferedCount == 0 && receiver.nextDeadline == nil)
}

@Test func lossyHigherLatencyRouteAllowsOneTimelyRepairWithinABoundedHold() {
    let receiver = RTCAudioReceiver(); receiver.nackEnabled = true; receiver.roundTripMilliseconds = 100
    receiver.push(audio(1,0), now: 0); _ = receiver.takeReady(now: 20)
    receiver.push(audio(3,1920), now: 40)
    #expect(receiver.takeNacks(now: 40) == [2])
    receiver.push(audio(2,960), now: 140)
    #expect(receiver.takeReady(now: 160).map(\.sequence) == [2])
    #expect(receiver.takeReady(now: 200).map(\.sequence) == [3])
    #expect(receiver.nextDeadline == nil)
}

@Test func sustainedLossResumesAtCurrentSpeechInsteadOfWedgingTheSequenceWindow() {
    let receiver = RTCAudioReceiver()
    receiver.push(audio(1,0), now: 0); _ = receiver.takeReady(now: 20)
    receiver.push(audio(180,179 * 960), now: 3600)
    #expect(receiver.takeReady(now: 3700).map(\.sequence) == [180])
    #expect(receiver.nextDeadline == nil)
}

@Test func repairResendsIdenticalCiphertextWithAgeRetryAndRateLimits() throws {
    let sender = try RTCSRTP(masterKey: Data(repeating: 1, count: 16), masterSalt: Data(repeating: 2, count: 12))
    let cache = RTCAudioRepairCache()
    let original = try sender.protectAudio(payload: Data([0xf8,0xff,0xfe]), payloadType: 111,
        ssrc: 12, timestamp: 0, index: 65536)
    cache.remember(index: 0, packet: original, now: 0)
    #expect(cache.repairs([0,0,0], now: 20) == [original])
    #expect(cache.repairs([0], now: 40) == [original])
    #expect(cache.repairs([0], now: 60).isEmpty)
    let receiver = try RTCSRTP(masterKey: Data(repeating: 1, count: 16), masterSalt: Data(repeating: 2, count: 12))
    // Seed the receiver's rollover estimate before simulating a dropped packet.
    let previous = try sender.protectAudio(payload: Data([0xf8,0xff,0xfe]), payloadType: 111,
        ssrc: 12, timestamp: 0, index: 65535)
    #expect(try receiver.unprotectAudio(previous) != nil)
    #expect(try receiver.unprotectAudio(original)?.sequence == 65536)
    #expect(try receiver.unprotectAudio(original) == nil, "A delivered repair is replay-protected")
    cache.remember(index: 1, packet: original, now: 60)
    #expect(cache.repairs([1], now: 220).isEmpty)
    for index in 1...10 { cache.remember(index: UInt16(index), packet: original, now: 250) }
    let first = cache.repairs(Array(1...10), now: 260)
    let second = cache.repairs(Array(1...10), now: 270)
    let third = cache.repairs(Array(1...10), now: 280)
    #expect(first.count <= 4 && first.count + second.count + third.count <= 6)
}

@Test func audioGapsFollowSequenceNumbersAndDoNotMistakeDTXForLoss() {
    let receiver = RTCAudioReceiver()
    receiver.push(audio(1, 0), now: 0)
    let first = receiver.takeReady(now: 20)
    #expect(first.first?.missingPackets == 0)
    receiver.push(audio(2, 960 * 12), now: 240)
    let afterDTX = receiver.takeReady(now: 300)
    #expect(afterDTX.first?.missingPackets == 0)
    receiver.push(audio(5, 960 * 15), now: 310)
    let afterLoss = receiver.takeReady(now: 500)
    #expect(afterLoss.map(\.sequence) == [3, 4, 5] && afterLoss.map(\.lost) == [true, true, false])
    #expect(afterLoss.first?.timestamp == 960 * 13 && afterLoss.first?.missingFrameSamples == 960)
    #expect(afterLoss.last?.missingPackets == 0)
}

@Test func aMissingPacketIsReportedAtItsOwnPlayoutTimeWithItsSuccessorForFEC() {
    let receiver = RTCAudioReceiver()
    receiver.push(audio(1, 0), now: 0)
    #expect(receiver.takeReady(now: 20).map(\.sequence) == [1])
    // Packet 2 is lost; 3 and 4 arrive on time. The hold grows to wait for a repair.
    receiver.push(audio(3, 1920), now: 40)
    receiver.push(audio(4, 2880), now: 60)
    let due = receiver.nextDeadline!
    #expect(receiver.takeReady(now: due - 1).isEmpty)
    let lost = receiver.takeReady(now: due)
    #expect(lost.map(\.sequence) == [2] && lost.first?.lost == true && lost.first?.timestamp == 960)
    #expect(lost.first?.recovery == Data([0xf8,0xff,0xfe]) && lost.first?.payload.isEmpty == true)
    // Packet 3 follows one packet length later, in its own slot, with no gap left to conceal.
    #expect(receiver.nextDeadline == due + 20)
    let next = receiver.takeReady(now: due + 20)
    #expect(next.map(\.sequence) == [3] && next.first?.missingPackets == 0)
    #expect(receiver.skippedPackets == 1)
    #expect(receiver.timelineSummary.first?.contains("lost in slot 1, skipped 0") == true)
}

@Test func aLongRunOfMissingPacketsIsConcealedWithTheNextPacket() {
    let receiver = RTCAudioReceiver()
    receiver.push(audio(1, 0), now: 0)
    _ = receiver.takeReady(now: 20)
    receiver.push(audio(8, 6720), now: 140)
    let released = receiver.takeReady(now: 1000)
    #expect(released.map(\.sequence) == [8] && released.first?.lost == false && released.first?.missingPackets == 6)
    #expect(receiver.skippedPackets == 6)
}

@Test func passThroughHandsEveryPacketOnAtOnceAndStillRequestsRepairs() {
    let receiver = RTCAudioReceiver(); receiver.passThrough = true; receiver.nackEnabled = true; receiver.roundTripMilliseconds = 30
    receiver.push(audio(1, 0), now: 0)
    #expect(receiver.takeReady(now: 0).map(\.sequence) == [1] && receiver.nextDeadline == nil)
    // Packet 2 is missing when 3 arrives. Nothing is held back or reported as lost.
    receiver.push(audio(3, 1920), now: 40)
    #expect(receiver.takeReady(now: 40).map(\.sequence) == [3])
    #expect(receiver.takeNacks(now: 40) == [2] && receiver.nextDeadline == 70)
    #expect(receiver.takeNacks(now: 60).isEmpty)
    // The repair arrives out of order and is handed on with its own timestamp.
    receiver.push(audio(2, 960), now: 65)
    let repair = receiver.takeReady(now: 65)
    #expect(repair.map(\.sequence) == [2] && repair.first?.timestamp == 960 && repair.first?.lost == false)
    #expect(receiver.repairedPackets == 1 && receiver.requestedRepairs == 1 && receiver.latePackets == 1)
    #expect(receiver.takeNacks(now: 70).isEmpty && receiver.nextDeadline == nil)
    // A repair that never comes is asked for twice, then given up.
    receiver.push(audio(5, 3840), now: 80)
    #expect(receiver.takeReady(now: 80).map(\.sequence) == [5])
    #expect(receiver.takeNacks(now: 80) == [4])
    #expect(receiver.takeNacks(now: 110) == [4])
    #expect(receiver.takeNacks(now: 140).isEmpty && receiver.requestedRepairs == 3)
    #expect(receiver.takeNacks(now: 480).isEmpty && receiver.nextDeadline == nil)
    // A burst after a stall passes whole: no cap on how many arrive together.
    for index in 6...80 { receiver.push(audio(UInt64(index), UInt32(index - 1) * 960), now: 2_000) }
    #expect(receiver.takeReady(now: 2_000).count == 75 && receiver.queueDrops == 0)
    #expect(receiver.diagnosticState.hasSuffix(",passThrough"))
    #expect(receiver.timelineSummary.first?.contains("gaps>=80ms 1, longest 1920 ms") == true)
}

@Test func passThroughNumbersAudioWithoutTelephoneEventsSoTheyDoNotLookLikeLoss() {
    let receiver = RTCAudioReceiver(); receiver.passThrough = true
    receiver.push(audio(1, 0), now: 0)
    receiver.noteTelephoneEvent(audio(2, 960), now: 20)
    receiver.noteTelephoneEvent(audio(3, 960), now: 40)
    receiver.push(audio(4, 2880), now: 60)
    // A DTX pause keeps the sequence running: only the timestamp jumps.
    receiver.push(audio(5, 48_000), now: 1_000)
    #expect(receiver.takeReady(now: 1_000).map(\.mediaSequence) == [1, 2, 3])
}

@Test func passThroughTakesARedundantCopyOnlyForAPacketThatDidNotCome() {
    let receiver = RTCAudioReceiver(); receiver.passThrough = true
    receiver.push(audio(1, 0), now: 0)
    #expect(!receiver.acceptsREDRecovery(sequence: 1, source: 12), "already heard")
    #expect(receiver.acceptsREDRecovery(sequence: 2, source: 12))
    #expect(!receiver.acceptsREDRecovery(sequence: 2, source: 13), "another source")
    receiver.push(audio(3, 1920), now: 40)
    // Packet 2 comes as the redundant copy in packet 3's RED payload, 20 ms late.
    #expect(receiver.acceptsREDRecovery(sequence: 2, source: 12))
    #expect(receiver.push(audio(2, 960), now: 40, recoveredRED: true))
    #expect(!receiver.push(audio(2, 960), now: 41, recoveredRED: true), "a duplicate is not handed on")
    #expect(receiver.takeReady(now: 41).map(\.sequence) == [1, 3, 2])
    #expect(receiver.receivedPackets == 2)
}

@Test func diagnosticTimelineSplitsAndCutsLines() {
    let items = (1...40).map { "12:3\($0 % 10).4L\($0 * 10)" }
    let lines = DiagnosticTimeline.lines("dry:", items, limit: 60, lines: 3)
    #expect(lines.count == 3)
    #expect(lines.allSatisfy { $0.hasPrefix("dry:") && $0.utf8.count <= 62 })
    #expect(lines.last?.hasSuffix(" …") == true)
    #expect(DiagnosticTimeline.lines("dry:", []) == [])
    #expect(DiagnosticTimeline.lines("dry:", ["a", "b"]) == ["dry: a b"])
}

@Test func rtcpLossReportsMatchLocalSSRCAndRejectTruncatedBlocks() {
    var report = Data(repeating: 0, count: 4)
    report.append(contentsOf: [0, 0, 0, 12, 64]); report.append(Data(repeating: 0, count: 19))
    #expect(RTCPAudioLoss.fraction(type: 201, reportCount: 1, body: report, audioSSRC: 12) == 64)
    #expect(RTCPAudioLoss.fraction(type: 201, reportCount: 1, body: report, audioSSRC: 13) == nil)
    #expect(RTCPAudioLoss.fraction(type: 201, reportCount: 2, body: report, audioSSRC: 12) == nil)
    var sender = Data(repeating: 0, count: 24); sender.append(report.dropFirst(4))
    #expect(RTCPAudioLoss.fraction(type: 200, reportCount: 1, body: sender, audioSSRC: 12) == 64)
}

@Test(arguments: [false, true])
func authenticatedAudioGoodbyeAllowsAReplacementWithAFreshRTPClock(useRED: Bool) throws {
    let engine = try SwiftRTCEngine(videoEnabled: false, dataChannelEnabled: false)
    let answer = try engine.makeOffer().replacingOccurrences(of: "a=setup:actpass", with: "a=setup:passive")
        + "a=candidate:1 1 UDP 1234 127.0.0.1 18776 typ host\r\n"
    _ = try engine.applyAnswer(answer)
    let key = Data(repeating: 3, count: 32), salt = Data(repeating: 5, count: 12)
    let sender = try RTCSRTP(masterKey: key, masterSalt: salt)
    let receiver = try RTCSRTP(masterKey: key, masterSalt: salt)
    let oldSSRC: UInt32 = 12, newSSRC: UInt32 = 13
    let opus = Data([0xf8, 0xff, 0xfe])

    func packet(_ source: UInt32, _ index: UInt64, _ timestamp: UInt32,
                payload: Data = Data([0xf8, 0xff, 0xfe]), type: UInt8 = 111) throws -> Data {
        try sender.protectAudio(payload: payload, payloadType: type, ssrc: source, timestamp: timestamp,
                                index: index, contributingSources: [source + 100])
    }

    func goodbye(_ source: UInt32) throws -> Data {
        var packet = Data([0x81, 203, 0, 1])
        packet.rtc32(source)
        return try sender.protectControl(packet)
    }

    func playout(_ events: [NativeRTCSession.Event]) -> [UInt64] {
        events.compactMap {
            if case .opus(let bytes, let timestamp) = $0, bytes == opus { return timestamp }
            return nil
        }
    }

    let first = try packet(oldSSRC, 10, 970_000)
    try engine.receiveMediaRTP(first, using: receiver, now: 1)
    try engine.tick(now: 21)
    #expect(playout(engine.takeEvents()) == [970_000])

    // A competing SSRC cannot displace active audio. Neither an unverified
    // goodbye nor an authentic goodbye naming another source changes that.
    try engine.receiveMediaRTP(packet(newSSRC, 1, 960), using: receiver, now: 22)
    try engine.receiveMediaRTCP(goodbye(99), using: receiver, now: 23)
    var forged = try goodbye(oldSSRC)
    forged[8] ^= 1
    try engine.receiveMediaRTCP(forged, using: receiver, now: 24)
    try engine.receiveMediaRTP(packet(oldSSRC, 11, 970_960), using: receiver, now: 25)
    try engine.tick(now: 43)
    let surviving = engine.takeEvents()
    #expect(playout(surviving) == [970_960])
    #expect(!surviving.contains { if case .remoteAudioEnded = $0 { return true }; return false })

    try engine.receiveMediaRTP(packet(oldSSRC, 12, 971_920), using: receiver, now: 44)
    let valid = try goodbye(oldSSRC)
    try engine.receiveMediaRTCP(valid, using: receiver, now: 45)
    let ended = engine.takeEvents()
    #expect(ended.count == 2)
    if ended.count == 2 {
        guard case .remoteAudioEnded = ended[0], case .audioContributors(let sources) = ended[1] else {
            Issue.record("Expected an audio playout reset followed by an empty contributor list")
            return
        }
        #expect(sources.isEmpty)
    }

    try engine.receiveMediaRTP(first, using: receiver, now: 46)
    #expect(receiver.receiveStatistics.replayDrops == 1)
    try engine.receiveMediaRTP(packet(oldSSRC, 13, 972_880), using: receiver, now: 47)
    #expect(engine.nextDeadline == nil, "Queued and late packets from the ended source are discarded")

    let payload = useRED ? Data([111]) + opus : opus
    try engine.receiveMediaRTP(packet(newSSRC, 2, 1_920, payload: payload, type: useRED ? 97 : 111),
                               using: receiver, now: 48)
    try engine.receiveMediaRTCP(valid, using: receiver, now: 49)
    try engine.receiveMediaRTCP(goodbye(oldSSRC), using: receiver, now: 50)
    try engine.tick(now: 68)
    let resumed = engine.takeEvents()
    #expect(playout(resumed) == [1_920])
    #expect(resumed.contains { if case .audioContributors([113]) = $0 { return true }; return false })
    #expect(!resumed.contains {
        switch $0 {
        case .remoteAudioEnded, .opusGap: true
        default: false
        }
    })
}

@Test func passThroughEngineHandsPacketsAndLateRedundantCopiesOnAsTheyArrive() throws {
    let engine = try SwiftRTCEngine(videoEnabled: false, dataChannelEnabled: false)
    engine.audioPassThrough = true
    let answer = try engine.makeOffer().replacingOccurrences(of: "a=setup:actpass", with: "a=setup:passive")
        + "a=candidate:1 1 UDP 1234 127.0.0.1 18776 typ host\r\n"
    _ = try engine.applyAnswer(answer)
    let key = Data(repeating: 3, count: 32), salt = Data(repeating: 5, count: 12)
    let sender = try RTCSRTP(masterKey: key, masterSalt: salt)
    let receiver = try RTCSRTP(masterKey: key, masterSalt: salt)
    let opus = Data([0xf8, 0xff, 0xfe]), previous = Data([0xf8, 0x01, 0x02])
    func packet(_ index: UInt64, _ timestamp: UInt32, payload: Data, type: UInt8) throws -> Data {
        try sender.protectAudio(payload: payload, payloadType: type, ssrc: 12, timestamp: timestamp, index: index)
    }
    func arrived(_ events: [NativeRTCSession.Event]) -> [String] {
        events.compactMap {
            switch $0 {
            case .opusPacket(let bytes, let timestamp, let sequence): "\(bytes == opus ? "p" : "r")\(timestamp)/\(sequence)"
            case .opus, .opusLost, .opusGap: "classic"
            default: nil
            }
        }
    }
    // `receive` drains after every datagram; `tick` does the same here.
    try engine.receiveMediaRTP(packet(10, 0, payload: opus, type: 111), using: receiver, now: 1)
    try engine.tick(now: 1)
    #expect(arrived(engine.takeEvents()) == ["p0/10"])
    // Packet 11 is lost; packet 12 carries it as RFC 2198 redundancy, offset 960.
    let offset = 960, red = Data([0x80 | 111, UInt8(offset >> 6), UInt8((offset & 0x3f) << 2), UInt8(previous.count), 111]) + previous + opus
    try engine.receiveMediaRTP(packet(12, 1920, payload: red, type: 97), using: receiver, now: 41)
    try engine.tick(now: 41)
    #expect(arrived(engine.takeEvents()) == ["r960/11", "p1920/12"])
    #expect(engine.diagnostics.audioREDRecovered == 1)
    try engine.tick(now: 200)
    #expect(arrived(engine.takeEvents()).isEmpty)
}
