#if !os(watchOS)
import Foundation
import Testing
@testable import SwiftRTC

@Test func retiringRTPPreservesReplayProtectionAcrossManySources() throws {
    let key = Data(repeating: 7, count: 32), salt = Data(repeating: 8, count: 12)
    let sender = try RTCSRTP(masterKey: key, masterSalt: salt)
    let receiver = try RTCSRTP(masterKey: key, masterSalt: salt)
    var first = Data()
    for id: UInt32 in 1000..<1040 {
        let packet = try sender.protectAudio(payload: Data([0x65]), payloadType: 107, ssrc: id, timestamp: 1, index: 10)
        if id == 1000 { first = packet }
        #expect(try receiver.unprotectAudio(packet) != nil)
        receiver.retireRTP(ssrc: id)
    }
    #expect(try receiver.unprotectAudio(first) == nil)
    let oldGap = try sender.protectAudio(payload: Data([0x65]), payloadType: 107, ssrc: 1000, timestamp: 1, index: 9)
    #expect(try receiver.unprotectAudio(oldGap) == nil)
    // Unauthenticated data must not erase a retired replay high-water mark.
    var forged = try sender.protectAudio(payload: Data([0x65]), payloadType: 107, ssrc: 1000, timestamp: 1, index: 11)
    forged[forged.count - 1] ^= 1
    #expect(try receiver.unprotectAudio(forged) == nil)
    #expect(try receiver.unprotectAudio(first) == nil)
    let next = try sender.protectAudio(payload: Data([0x65]), payloadType: 107, ssrc: 1000, timestamp: 1, index: 11)
    #expect(try receiver.unprotectAudio(next) != nil)
    #expect(try receiver.unprotectAudio(next) == nil)
}

@Test func receiverCapacityIsReusedAfterMoreThanSixteenRetirements() throws {
    let engine = try SwiftRTCEngine(videoEnabled: true, dataChannelEnabled: false)
    var answer = try engine.makeOffer().replacingOccurrences(of: "a=setup:actpass", with: "a=setup:passive")
    answer = answer.replacingOccurrences(of: "a=mid:1\r\n", with: "a=mid:1\r\na=x-ssrc-range:1000-1999\r\n")
    answer += "a=candidate:1 1 UDP 1234 127.0.0.1 18776 typ host\r\n"
    _ = try engine.applyAnswer(answer)
    for i in 0..<40 {
        try engine.receiveVideo(.init(payload: Data([0x65, 1]), timestamp: UInt32(i), sequence: 1, ssrc: UInt32(1000 + i), payloadType: 107), now: UInt64(i))
        let current = engine.diagnostics.currentVideoRecovery
        #expect(current.count == 1 && current.first?.ordinal == UInt64(i + 1) && current.first?.generation == UInt64(i))
        #expect(engine.retireIncomingVideo(mid: "1") == UInt64(i + 1))
        #expect(engine.diagnostics.currentVideoRecovery.isEmpty)
    }
    #expect(engine.diagnostics.incomingVideoRTPPackets == 40)
}

@Test(arguments: [false, true])
func fullGalleryPreservesPresentationAndItsEncryptedRepairPackets(presentationFirst: Bool) throws {
    let engine = try SwiftRTCEngine(videoEnabled: true, dataChannelEnabled: false, additionalReceiveVideoSections: 15,
                                    receiveVideoRTX: true, receiveOnlySharingVideo: true)
    var answer = try engine.makeOffer().replacingOccurrences(of: "a=setup:actpass", with: "a=setup:passive")
        .replacingOccurrences(of: "a=recvonly", with: "a=sendonly")
    let presentation = 17
    for mid in 1...presentation {
        let source = mid * 1000
        answer = answer.replacingOccurrences(of: "a=mid:\(mid)\r\n", with:
            "a=mid:\(mid)\r\na=x-ssrc-range:\(source)-\(source + 99)\r\na=ssrc-group:FID \(source) \(source + 50)\r\n")
    }
    answer += "a=candidate:1 1 UDP 1234 127.0.0.1 18776 typ host\r\n"
    _ = try engine.applyAnswer(answer)
    #expect(engine.screenShareReceiveMID == String(presentation))
    #expect(engine.incomingSRTPSourceLimit == 36)
    let key = Data(repeating: 3, count: 32), salt = Data(repeating: 5, count: 12)
    let sender = try RTCSRTP(masterKey: key, masterSalt: salt)
    let receiver = try RTCSRTP(masterKey: key, masterSalt: salt, maximumActiveSources: engine.incomingSRTPSourceLimit)
    let audio = try sender.protectAudio(payload: Data([0xf8, 0xff, 0xfe]), payloadType: 111, ssrc: 12, timestamp: 0, index: 1)
    try engine.receiveMediaRTP(audio, using: receiver, now: 1)
    let cameras = Array(1..<presentation)
    for mid in presentationFirst ? [presentation] + cameras : cameras + [presentation] {
        let source = UInt32(mid * 1000)
        let midExtension = try RTCSRTP.HeaderExtensions([1: Data(String(mid).utf8)])
        let start = try sender.protectAudio(payload: Data([0x65, 1]), payloadType: 107, ssrc: source,
                                           timestamp: 90000, index: 1, extensions: midExtension)
        let end = try sender.protectAudio(payload: Data([0x65, 3]), payloadType: 107, ssrc: source,
                                         timestamp: 90000, index: 3, marker: true, extensions: midExtension)
        let repair = try sender.protectAudio(payload: Data([0, 2, 0x65, 2]), payloadType: 99, ssrc: source + 50,
                                            timestamp: 90000, index: 1, extensions: midExtension)
        for packet in [start, end, repair] { try engine.receiveMediaRTP(packet, using: receiver, now: 1) }
    }
    let recovery = engine.diagnostics.currentVideoRecovery
    #expect(recovery.count == presentation)
    #expect(engine.diagnostics.incomingVideoRTPPackets == 51)
    #expect(engine.diagnostics.rejectedRTP == 0 && receiver.receiveStatistics.ssrcBudgetDrops == 0)
    #expect(receiver.receiveStatistics.authenticated == 52)
    #expect(try receiver.unprotectAudio(audio) == nil)
}

@Test(arguments: [false, true])
func coalescedGalleryRetainsPresentationAtItsRemoteSourceLimit(presentationFirst: Bool) async throws {
    let transport = try AppleRTCTransport(configuration: .init(videoEnabled: true, dataChannelEnabled: false,
        additionalReceiveVideoSections: 15, receiveOnlySharingVideo: true), coalesceVideo: true)
    let unit = try H264AccessUnit(nalUnits: [Data([0x65, 1])], timestamp: 1)
    let cameras: [UInt32] = Array(1...16)
    let order: [UInt32] = presentationFirst ? [17] + cameras : cameras + [17]
    let arrivals: [UInt32] = presentationFirst ? order + [18] : cameras + [18, 17]
    for source in arrivals {
        transport.routeRTCEvent(.h264(unit, ssrc: source, mid: String(source), generation: 0, ordinal: UInt64(source)))
    }
    var wakeups = transport.videoWakeups.makeAsyncIterator()
    _ = try #require(await wakeups.next())
    let batch = transport.takeVideoBatch()
    #expect(batch.map(\.ssrc) == order)
    await transport.close()
}

private struct VideoDepartureFixture {
    let engine: SwiftRTCEngine
    let sender: RTCSRTP
    let receiver: RTCSRTP

    init() throws {
        engine = try SwiftRTCEngine(videoEnabled: true, dataChannelEnabled: false, additionalReceiveVideoSections: 1,
                                    receiveVideoRTX: true)
        var answer = try engine.makeOffer().replacingOccurrences(of: "a=setup:actpass", with: "a=setup:passive")
            .replacingOccurrences(of: "a=recvonly", with: "a=sendonly")
        answer = answer.replacingOccurrences(of: "a=mid:1\r\n", with:
            "a=mid:1\r\na=x-ssrc-range:1000-1999\r\na=ssrc-group:FID 1000 1050\r\n")
            .replacingOccurrences(of: "a=mid:2\r\n", with: "a=mid:2\r\na=x-ssrc-range:2000-2999\r\n")
        answer += "a=candidate:1 1 UDP 1234 127.0.0.1 18776 typ host\r\n"
        _ = try engine.applyAnswer(answer)
        let key = Data(repeating: 3, count: 32), salt = Data(repeating: 5, count: 12)
        sender = try RTCSRTP(masterKey: key, masterSalt: salt)
        receiver = try RTCSRTP(masterKey: key, masterSalt: salt)
    }

    func video(_ source: UInt32, index: UInt64 = 1, now: UInt64, marker: Bool = false,
               payloadType: UInt8 = 107, payload: [UInt8] = [0x65, 1]) throws {
        let packet = try sender.protectAudio(payload: Data(payload), payloadType: payloadType, ssrc: source,
                                             timestamp: 90000, index: index, marker: marker)
        try engine.receiveMediaRTP(packet, using: receiver, now: now)
    }

    func goodbye(_ sources: [UInt32], count: UInt8? = nil, suffix: [UInt8] = []) -> Data {
        var packet = Data([0x80 | (count ?? UInt8(sources.count)), 203])
        packet.rtc16(UInt16(sources.count + suffix.count / 4))
        for source in sources { packet.rtc32(source) }
        packet.append(contentsOf: suffix)
        return packet
    }

    func receiveGoodbye(_ packet: Data, now: UInt64) throws {
        try engine.receiveMediaRTCP(sender.protectControl(packet), using: receiver, now: now)
    }
}

@Test func authenticatedVideoGoodbyeRetiresTheNamedSourceAndItsRepairStream() throws {
    let f = try VideoDepartureFixture()
    try f.video(1000, now: 1)
    try f.video(1000, index: 3, now: 2, marker: true)
    try f.video(1050, now: 3, payloadType: 99, payload: [0, 2, 0x65, 2])
    try f.video(1002, now: 4)
    try f.video(2000, now: 5)
    #expect(f.engine.diagnostics.currentVideoRecovery.map(\.ordinal) == [1, 2, 3])
    #expect(f.engine.diagnostics.incomingVideoRTPPackets == 5)
    let raw = f.goodbye([1000], suffix: [2, 65, 66, 0])
    try f.engine.receiveControl(raw, now: 6)
    var forged = try f.sender.protectControl(raw)
    let authenticated = forged
    forged[forged.count - 5] ^= 1
    try f.engine.receiveMediaRTCP(forged, using: f.receiver, now: 7)
    #expect(f.engine.diagnostics.currentVideoRecovery.count == 3 && f.engine.takeEvents().isEmpty)

    try f.engine.receiveMediaRTCP(authenticated, using: f.receiver, now: 8)
    #expect(f.engine.diagnostics.currentVideoRecovery.map(\.ordinal) == [2, 3])
    let ended = try #require(f.engine.takeEvents().first)
    guard case .remoteVideoEnded(let endedSource, let mid, let ordinal) = ended else {
        Issue.record("Expected the video source retirement event")
        return
    }
    #expect(endedSource == 1000 && mid == "1" && ordinal == 1)

    try f.engine.receiveMediaRTCP(authenticated, using: f.receiver, now: 9)
    try f.video(1000, index: 4, now: 10)
    try f.video(1050, index: 2, now: 11, payloadType: 99, payload: [0, 2, 0x65, 2])
    #expect(f.engine.diagnostics.incomingVideoRTPPackets == 5 && f.engine.takeEvents().isEmpty)
    try f.video(1003, now: 12)
    try f.video(1000, index: 4, now: 2010)
    #expect(f.engine.diagnostics.currentVideoRecovery.map(\.ordinal) == [2, 3, 4])
    try f.video(1000, index: 5, now: 2011)
    #expect(f.engine.diagnostics.currentVideoRecovery.map(\.ordinal) == [2, 3, 4, 5])
    #expect(f.receiver.receiveStatistics.replayDrops == 1)
}

@Test func videoGoodbyeValidatesTheEntireSourceListBeforeRetiringAnything() throws {
    let f = try VideoDepartureFixture()
    try f.video(1000, now: 1)
    try f.video(2000, now: 2)
    try f.receiveGoodbye(f.goodbye([1000], count: 2), now: 3)
    try f.receiveGoodbye(f.goodbye([1000], suffix: [9, 65, 0, 0]), now: 4)
    try f.receiveGoodbye(f.goodbye([1000], suffix: [1, 65, 0, 1]), now: 5)
    #expect(f.engine.diagnostics.currentVideoRecovery.count == 2 && f.engine.takeEvents().isEmpty)
    var report = Data([0x80, 201, 0, 1])
    report.rtc32(77)
    var padded = f.goodbye([1000, 2000, 3000], suffix: [1, 65, 0, 0, 0, 0, 0, 4])
    padded[0] |= 0x20
    try f.receiveGoodbye(report + padded, now: 6)
    #expect(f.engine.diagnostics.currentVideoRecovery.isEmpty)
    let ended = f.engine.takeEvents().compactMap { event -> UInt32? in
        if case .remoteVideoEnded(let ssrc, _, _) = event { return ssrc }
        return nil
    }
    #expect(ended == [1000, 2000])
}

@Test func videoGoodbyeReusesSRTPAndControlCapacityWithoutForgettingReplays() throws {
    let f = try VideoDepartureFixture()
    var firstControl: Data?
    for id: UInt32 in 1100..<1148 {
        let now = UInt64(id)
        try f.video(id, now: now)
        let goodbye = try f.sender.protectControl(f.goodbye([id]))
        if firstControl == nil { firstControl = goodbye }
        try f.engine.receiveMediaRTCP(goodbye, using: f.receiver, now: now)
        #expect(f.engine.diagnostics.currentVideoRecovery.isEmpty)
        #expect(f.engine.takeEvents().count == 1)
    }
    let retired = try #require(firstControl)
    #expect(try f.receiver.unprotectControl(retired) == nil)
    #expect(f.receiver.receiveStatistics.ssrcBudgetDrops == 0)
    #expect(f.engine.diagnostics.incomingVideoRTPPackets == 48)
}

@Test func newCameraReclaimsOnlyItsOwnInactiveSourceInAFullGallery() throws {
    let f = try VideoDepartureFixture()
    try f.video(1000, now: 1)
    for id: UInt32 in 1001...1007 { try f.video(id, now: 3_000) }
    for id: UInt32 in 2000...2007 { try f.video(id, now: 3_000) }
    #expect(f.engine.diagnostics.currentVideoRecovery.count == 16)
    try f.video(1010, now: 5_000)
    #expect(f.engine.diagnostics.incomingVideoRTPPackets == 16 && f.engine.takeEvents().isEmpty)

    try f.video(1010, index: 2, now: 5_001)
    let ended = try #require(f.engine.takeEvents().first)
    guard case .remoteVideoEnded(let previous, let mid, let ordinal) = ended else {
        Issue.record("Expected the old camera on the replacement channel to retire")
        return
    }
    #expect(previous == 1000 && mid == "1" && ordinal == 1)
    #expect(f.engine.diagnostics.currentVideoRecovery.map(\.ordinal) == Array(2...17).map(UInt64.init))
    try f.video(1000, index: 2, now: 5_002)
    #expect(f.engine.diagnostics.incomingVideoRTPPackets == 17 && f.engine.takeEvents().isEmpty)
}

@Test func coalescedVideoRetiresOnlyTheNamedSourceLifetime() async throws {
    let transport = try AppleRTCTransport(configuration: .init(dataChannelEnabled: false), coalesceVideo: true)
    let frame = try H264AccessUnit(nalUnits: [Data([0x65, 1])], timestamp: 1)
    transport.routeRTCEvent(.h264(frame, ssrc: 10, mid: "1", generation: 0, ordinal: 1))
    let pulled = try #require(transport.takeVideoBatch().first)
    #expect(transport.isCurrentVideoSource(pulled))
    transport.routeRTCEvent(.h264(frame, ssrc: 10, mid: "1", generation: 0, ordinal: 1))
    transport.routeRTCEvent(.h264(frame, ssrc: 11, mid: "1", generation: 0, ordinal: 2))
    transport.routeRTCEvent(.remoteVideoEnded(ssrc: 10, mid: "1", ordinal: 1))
    #expect(!transport.isCurrentVideoSource(pulled))
    #expect(transport.takeVideoBatch().map(\.ssrc) == [11])
    transport.routeRTCEvent(.h264(frame, ssrc: 10, mid: "1", generation: 0, ordinal: 3))
    transport.routeRTCEvent(.remoteVideoEnded(ssrc: 10, mid: "1", ordinal: 1))
    let new = try #require(transport.takeVideoBatch().first)
    #expect(new.ordinal == 3 && new.sequence == 1 && transport.isCurrentVideoSource(new))
    #expect(!transport.isCurrentVideoSource(pulled))
    await transport.close()
}

@Test func coalescedVideoDoesNotOverflowReliableControlAndRetainsSlowSources() async throws {
    let transport = try AppleRTCTransport(configuration: .init(dataChannelEnabled: false), coalesceVideo: true)
    let key = try H264AccessUnit(nalUnits: [Data([0x65, 1])], timestamp: 1)
    transport.routeRTCEvent(.connected)
    for id: UInt32 in 1...6 { transport.routeRTCEvent(.h264(key, ssrc: id, mid: String(id), generation: 0, ordinal: UInt64(id))) }
    for i in 0..<1000 {
        let delta = try H264AccessUnit(nalUnits: [Data([0x41, UInt8(truncatingIfNeeded: i)])], timestamp: UInt32(i + 2))
        transport.routeRTCEvent(.h264(delta, ssrc: 1, mid: "1", generation: 0, ordinal: 1))
    }
    for i in 0..<200 { transport.routeRTCEvent(.text(Data([UInt8(i)]))) }
    transport.routeRTCEvent(.channelReady)
    var control = transport.events.makeAsyncIterator()
    if case .rtc(.connected)? = await control.next() {} else { Issue.record("Connected control event was lost") }
    for i in 0..<200 {
        if case .rtc(.text(let data))? = await control.next() { #expect(data == Data([UInt8(i)])) }
        else { Issue.record("Reliable control order was interrupted"); break }
    }
    if case .rtc(.channelReady)? = await control.next() {} else { Issue.record("Channel control event was lost") }
    var wakeups = transport.videoWakeups.makeAsyncIterator()
    _ = try #require(await wakeups.next())
    let snapshot = transport.takeVideoBatch()
    #expect(snapshot.count == 6 && Set(snapshot.map(\.ordinal)).count == 6)
    #expect((snapshot.first { $0.mid == "1" }?.sequence ?? 0) > 1)
    #expect(snapshot.filter { $0.mid != "1" }.allSatisfy { $0.sequence == 1 })
    await transport.close()
}
#endif
