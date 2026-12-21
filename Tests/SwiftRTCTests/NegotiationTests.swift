import Foundation
import Testing
@testable import SwiftRTC

private func answer(video: Bool = true) throws -> String {
    try RTCSDP.offer(ufrag: "remote12", password: String(repeating: "p", count: 24), fingerprint: Data(repeating: 0xaa, count: 32), ssrc: 123, videoSSRC: video ? 456 : nil)
        .replacingOccurrences(of: "a=setup:actpass", with: "a=setup:passive") + "a=candidate:1 1 UDP 1234 127.0.0.1 18776 typ relay\r\n"
}

@Test func bundledFullICEH264NegotiationPreservesPayloadMIDProfileAndFeedback() throws {
    let parsed = try RTCSDP(answer: answer())
    #expect(!parsed.iceLite && parsed.videos.count == 1)
    let video = try #require(parsed.videos.first)
    #expect(video.payloadType == 107 && video.mid == "1" && video.profileLevelID == "42e01f")
    #expect(video.nack && video.pli && video.canSend && video.canReceive && video.midExtension == 1)
    #expect(parsed.maximumMessageSize == 65536)
    #expect(try RTCSDP(answer: answer().replacingOccurrences(of: "a=max-message-size:65536", with: "a=max-message-size:4294967295")).maximumMessageSize == 65536)
    #expect(try RTCSDP(answer: answer().replacingOccurrences(of: "a=sendrecv", with: "a=recvonly")).videos.first?.canReceive == false)
    #expect(try RTCSDP(answer: answer().replacingOccurrences(of: "a=max-message-size:65536", with: "a=max-message-size:1024")).maximumMessageSize == 1024)
    #expect(try RTCSDP(answer: answer().replacingOccurrences(of: "42e01f", with: "42001f")).videos.first?.profileLevelID == "42001f")
}

@Test func sdpRejectsUnsupportedH264TransportAmbiguityAndConflictingCredentials() throws {
    let original = try answer()
    for unsupported in [
        original.replacingOccurrences(of: "packetization-mode=1", with: "packetization-mode=0"),
        original.replacingOccurrences(of: "42e01f", with: "640c2a"),
        original.replacingOccurrences(of: "42e01f", with: "42e033"),
        original.replacingOccurrences(of: "a=rtcp-mux", with: ""),
        original.replacingOccurrences(of: "BUNDLE 0 1 2", with: "BUNDLE 0 1"),
        original.replacingOccurrences(of: "a=extmap:1 ", with: "a=extmap:15 "),
        original.replacingOccurrences(of: "a=mid:2", with: "a=mid:1"),
        original.replacingOccurrences(of: "a=rtpmap:107 H264/90000", with: "a=rtpmap:107 H264/90000\r\na=rtpmap:107 VP8/90000"),
        original + "a=ice-ufrag:conflict\r\n",
        original.replacingOccurrences(of: "a=max-message-size:65536", with: "a=max-message-size:invalid")
    ] { #expect(throws: SwiftRTCError.self) { try RTCSDP(answer: unsupported) } }
}

@Test func sdpDirectionsInheritFromTheSessionAndRejectDuplicateAttributes() throws {
    let original = try answer()
    let inherited = original.replacingOccurrences(of: "a=sendrecv\r\n", with: "")
        .replacingOccurrences(of: "t=0 0\r\n", with: "t=0 0\r\na=sendonly\r\n")
    let parsed = try RTCSDP(answer: inherited)
    #expect(parsed.canReceiveAudio && !parsed.canSendAudio)
    #expect(parsed.videos.first?.canReceive == true && parsed.videos.first?.canSend == false)
    let override = inherited.replacingOccurrences(of: "a=mid:0\r\n", with: "a=mid:0\r\na=recvonly\r\n")
    let overridden = try RTCSDP(answer: override)
    #expect(!overridden.canReceiveAudio && overridden.canSendAudio)
    #expect(overridden.videos.first?.canReceive == true && overridden.videos.first?.canSend == false)
    for duplicate in [
        inherited.replacingOccurrences(of: "t=0 0\r\n", with: "t=0 0\r\na=sendonly\r\n"),
        override.replacingOccurrences(of: "a=mid:0\r\n", with: "a=mid:0\r\na=inactive\r\n"),
        override.replacingOccurrences(of: "a=mid:1\r\n", with: "a=mid:1\r\na=recvonly\r\na=recvonly\r\n"),
    ] {
        #expect(throws: SwiftRTCError.self) { try RTCSDP(answer: duplicate) }
    }
}

@Test func fullICEAuthenticatedRoleConflictSwitchesThenAcceptsRemoteNomination() throws {
    let engine = try SwiftRTCEngine()
    let local = try engine.makeOffer()
    func localValue(_ prefix: String) -> String { String(local.split(whereSeparator: \.isNewline).first(where: { $0.hasPrefix(prefix) })!.dropFirst(prefix.count)) }
    let localUfrag = localValue("a=ice-ufrag:"), localPassword = localValue("a=ice-pwd:")
    _ = try engine.applyAnswer(answer(video: false))
    try engine.addRoute(id: 1, remoteAddress: Data([127,0,0,1]), port: 18776, now: 0)
    _ = engine.takeEvents()
    let request = try RTCSTUN.bindingRequest(transaction: Data(repeating: 7, count: 12), localUfrag: "remote12", remoteUfrag: localUfrag,
        remotePassword: localPassword, tieBreaker: UInt64.max, nominate: true)
    try engine.receive(request, route: 1, now: 10)
    #expect(engine.selectedRoute == 1)
    let output = engine.takeEvents().compactMap { event -> Data? in if case .datagram(_, let data) = event { data } else { nil } }
    let checks = output.compactMap { try? RTCSTUN($0) }
    #expect(checks.contains { $0.type == 1 && $0.value(0x8029) != nil && $0.value(0x802a) == nil })
    #expect(checks.contains { $0.type == 0x0101 && $0.authenticated(password: localPassword) })
    #expect(output.contains { $0.first == 22 })
}

@Test func unauthenticatedICERequestsNeverSelectRouteOrSwitchRole() throws {
    let engine = try SwiftRTCEngine()
    let local = try engine.makeOffer()
    let ufrag = String(local.split(whereSeparator: \.isNewline).first(where: { $0.hasPrefix("a=ice-ufrag:") })!.dropFirst(12))
    _ = try engine.applyAnswer(answer(video: false))
    try engine.addRoute(id: 1, remoteAddress: Data([127,0,0,1]), port: 18776, now: 0); _ = engine.takeEvents()
    let forged = try RTCSTUN.bindingRequest(transaction: Data(repeating: 7, count: 12), localUfrag: "remote12", remoteUfrag: ufrag,
        remotePassword: "wrong-password", tieBreaker: UInt64.max, nominate: true)
    try engine.receive(forged, route: 1, now: 10)
    #expect(engine.selectedRoute == nil && engine.takeEvents().isEmpty)
}

@Test func opusReceivePreferencesAreDirectionalAndDefaultOff() throws {
    let base = try answer().replacingOccurrences(of: "minptime=10;useinbandfec=1", with: "usedtx=1")
    let remote = try RTCSDP(answer: base)
    #expect(!remote.audioFECPreferred && remote.audioDTXPreferred)
    let both = try RTCSDP(answer: base.replacingOccurrences(of: "usedtx=1", with: "useinbandfec=1;usedtx=0"))
    #expect(both.audioFECPreferred && !both.audioDTXPreferred)
    #expect(throws: SwiftRTCError.self) { try RTCSDP(answer: base.replacingOccurrences(of: "usedtx=1", with: "usedtx=2")) }
    #expect(throws: SwiftRTCError.self) { try RTCSDP(answer: base.replacingOccurrences(of: "usedtx=1", with: "usedtx=1;usedtx=0")) }
    let offer = try RTCSDP.offer(ufrag: "remote12", password: String(repeating: "p", count: 24), fingerprint: Data(repeating: 0xaa, count: 32), ssrc: 123)
    #expect(offer.contains("a=fmtp:111 minptime=10;useinbandfec=1"))
    #expect(!offer.contains("usedtx="))
}

@Test func initialOfferUsesActpassAndStablePerSessionTLSID() throws {
    let session = try NativeRTCSession()
    let first = try session.makeOffer(), second = try session.makeOffer()
    #expect(first == second)
    #expect(first.contains("a=setup:actpass"))
    #expect(!first.contains("a=setup:active"))
    let ids = Set(first.split(whereSeparator: \.isNewline).filter { $0.hasPrefix("a=tls-id:") })
    #expect(ids.count == 1)
    let another = try NativeRTCSession().makeOffer()
    let otherIDs = Set(another.split(whereSeparator: \.isNewline).filter { $0.hasPrefix("a=tls-id:") })
    #expect(ids != otherIDs)
    #expect(throws: SwiftRTCError.self) {
        _ = try session.applyAnswer(first.replacingOccurrences(of: "a=setup:actpass", with: "a=setup:active") + "a=candidate:1 1 UDP 1234 127.0.0.1 18776 typ host\r\n")
    }
}

@Test func answerPayloadRemappingKeepsDirectionalRTPNumbers() throws {
    // The working Teams browser sample advertises H264 in its answer at a
    // different PT than its offer; our native offer has H264 PT 107.
    let mapped = try answer().replacingOccurrences(of: "SAVPF 111 97", with: "SAVPF 112 97")
        .replacingOccurrences(of: "rtpmap:111 ", with: "rtpmap:112 ")
        .replacingOccurrences(of: "fmtp:111 ", with: "fmtp:112 ")
        .replacingOccurrences(of: "rtcp-fb:111 ", with: "rtcp-fb:112 ")
        .replacingOccurrences(of: " 97\r\n", with: "\r\n")
        .replacingOccurrences(of: "a=rtpmap:97 red/48000/2\r\n", with: "")
        .replacingOccurrences(of: "a=fmtp:97 111/111\r\n", with: "")
        .replacingOccurrences(of: "SAVPF 107\r\n", with: "SAVPF 102\r\n")
        .replacingOccurrences(of: "rtpmap:107 ", with: "rtpmap:102 ")
        .replacingOccurrences(of: "fmtp:107 ", with: "fmtp:102 ")
        .replacingOccurrences(of: "rtcp-fb:107 ", with: "rtcp-fb:102 ")
    let answer = try RTCSDP(answer: mapped)
    #expect(answer.opusPayloadType == 112 && answer.isIncomingOpus(payloadType: 111))
    #expect(!answer.isIncomingOpus(payloadType: 112))
    let video = try #require(answer.videos.first)
    #expect(video.payloadType == 102 && video.receivePayloadType == 107)
    let incoming = RTCSRTP.Audio(payload: Data([0x65]), timestamp: 0, sequence: 1, ssrc: 1, payloadType: 107)
    let wrongDirection = RTCSRTP.Audio(payload: Data([0x65]), timestamp: 0, sequence: 1, ssrc: 1, payloadType: 102)
    #expect(answer.incomingVideo(for: incoming)?.payloadType == 102)
    #expect(answer.incomingVideo(for: wrongDirection) == nil)
    #expect(RTCSDP.offeredREDPT == 97 && answer.audioREDPayloadType == nil)
}

@Test func teamsObservedAudioVideoAnswerFeaturesParse() throws {
    // SDP structure is synthetic. Only codec and feedback fields are based on
    // the sanitized live browser observation; no endpoint data is included.
    let text = try answer()
        .replacingOccurrences(of: "opus/48000/2", with: "OPUS/48000/2")
        .replacingOccurrences(of: "red/48000/2", with: "RED/48000/2")
        .replacingOccurrences(of: "minptime=10;useinbandfec=1", with: "usedtx=1")
        .replacingOccurrences(of: "a=rtcp-fb:111 nack", with: "a=rtcp-fb:111 transport-cc")
        .replacingOccurrences(of: "SAVPF 107\r\n", with: "SAVPF 107 99\r\n")
        .replacingOccurrences(of: "profile-level-id=42e01f", with: "profile-level-id=42C02A")
        .replacingOccurrences(of: "a=rtpmap:107 H264/90000\r\n", with: "a=rtpmap:107 H264/90000\r\na=rtpmap:99 rtx/90000\r\na=fmtp:99 apt=107\r\n")
    let parsed = try RTCSDP(answer: text)
    #expect(parsed.opusPayloadType == 111 && parsed.audioREDPayloadType == 97)
    #expect(parsed.audioDTXPreferred && !parsed.audioFECPreferred && !parsed.audioNack)
    #expect(parsed.setup == "passive" && !parsed.iceLite)
    let video = try #require(parsed.videos.first)
    #expect(video.payloadType == 107 && video.profileLevelID == "42c02a")
    #expect(video.nack && video.pli && video.midExtension == 1)
}

@Test func dataChannelIsOptionalAndRTPOnlyOffersAreValid() throws {
    let session = try NativeRTCSession(configuration: .init(videoEnabled: true, dataChannelEnabled: false))
    let offer = try session.makeOffer()
    #expect(offer.contains("a=group:BUNDLE 0 1\r\n"))
    #expect(!offer.contains("m=application"))
    #expect(!offer.contains("a=sctp-port:"))
    let answer = try RTCSDP.offer(ufrag: "remote12", password: String(repeating: "p", count: 24), fingerprint: Data(repeating: 0xaa, count: 32), ssrc: 123, videoSSRC: 456, dataChannelEnabled: false)
        .replacingOccurrences(of: "a=setup:actpass", with: "a=setup:passive") + "a=candidate:1 1 UDP 1234 127.0.0.1 18776 typ host\r\n"
    #expect(try RTCSDP(answer: answer, dataChannelOffered: false).sctpPort == nil)
    #expect(try RTCSDP(answer: answer, dataChannelOffered: true).sctpPort == nil)
    let offeredButDeclined = try NativeRTCSession(configuration: .init(videoEnabled: true, dataChannelEnabled: true))
    do { try offeredButDeclined.sendText(Data("hello".utf8), now: 0); Issue.record("Not-ready channel accepted text") }
    catch let error as SwiftRTCError { #expect(error.errorDescription == "The Swift event channel is not ready.") }
    _ = try offeredButDeclined.applyAnswer(answer)
    do { try offeredButDeclined.sendText(Data("hello".utf8), now: 0); Issue.record("Declined channel accepted text") }
    catch let error as SwiftRTCError { #expect(error.errorDescription == "The RTC data channel was not negotiated.") }
    #expect(try !session.applyAnswer(answer).isEmpty)
    do { try session.sendText(Data("hello".utf8), now: 0); Issue.record("Unnegotiated channel accepted text") }
    catch let error as SwiftRTCError { #expect(error.errorDescription == "The RTC data channel was not negotiated.") }
    let audioOnly = try RTCSDP.offer(ufrag: "remote12", password: String(repeating: "p", count: 24), fingerprint: Data(repeating: 0xaa, count: 32), ssrc: 123, dataChannelEnabled: false)
    #expect(audioOnly.contains("a=group:BUNDLE 0\r\n") && !audioOnly.contains("m=application"))
    #expect(throws: SwiftRTCError.self) { try RTCSDP(answer: try selfContainedSCTPAnswer(), dataChannelOffered: false) }
}
private func selfContainedSCTPAnswer() throws -> String {
    try RTCSDP.offer(ufrag: "remote12", password: String(repeating: "p", count: 24), fingerprint: Data(repeating: 0xaa, count: 32), ssrc: 123)
        .replacingOccurrences(of: "a=setup:actpass", with: "a=setup:passive") + "a=candidate:1 1 UDP 1234 127.0.0.1 18776 typ host\r\n"
}

@Test func initialH264OfferAdvertisesValidated720p30Level() throws {
    let offer = try NativeRTCSession(configuration: .init(videoEnabled: true)).makeOffer()
    let fmtp = try #require(offer.split(whereSeparator: \.isNewline).first { $0.hasPrefix("a=fmtp:107 ") })
    #expect(fmtp.contains("profile-level-id=42e01f"))
    #expect(fmtp.contains("packetization-mode=1") && fmtp.contains("level-asymmetry-allowed=1"))
    #expect(fmtp.contains("max-fs=3600") && fmtp.contains("max-mbps=108000") && fmtp.contains("max-fps=3000"))
    #expect(!fmtp.contains("profile-level-id=42e02a"))
}

@Test func videoNegotiationReflectsRejectedAndDirectionalAnswers() throws {
    let original = try answer()
    let rejected = original.replacingOccurrences(of: "m=video 9 ", with: "m=video 0 ")
    let session = try NativeRTCSession()
    #expect(session.negotiatedVideo == nil)
    _ = try session.applyAnswer(rejected)
    let negotiation = try #require(session.negotiatedVideo)
    #expect(!negotiation.canSend && !negotiation.canReceive)
    let unit = try H264AccessUnit(nalUnits: [Data([0x65])], timestamp: 0)
    do { try session.sendH264(unit, now: 0); Issue.record("Rejected video accepted frame") }
    catch let error as SwiftRTCError { #expect(error.errorDescription == "Video sending was not negotiated.") }
    let bundled = try NativeRTCSession()
    let bundleOnly = rejected.replacingOccurrences(of: "a=mid:1\r\na=sendrecv", with: "a=mid:1\r\na=bundle-only\r\na=sendrecv")
    _ = try bundled.applyAnswer(bundleOnly)
    let bundledVideo = try #require(bundled.negotiatedVideo)
    #expect(bundledVideo.canSend && bundledVideo.canReceive)
    let unbundled = bundleOnly.replacingOccurrences(of: "BUNDLE 0 1 2", with: "BUNDLE 0 2")
    #expect(throws: SwiftRTCError.self) { _ = try NativeRTCSession().applyAnswer(unbundled) }
    let receiver = try NativeRTCSession()
    _ = try receiver.applyAnswer(original.replacingOccurrences(of: "a=mid:1\r\na=sendrecv", with: "a=mid:1\r\na=sendonly"))
    let receiveOnly = try #require(receiver.negotiatedVideo)
    #expect(!receiveOnly.canSend && receiveOnly.canReceive)
    let sender = try NativeRTCSession()
    _ = try sender.applyAnswer(original.replacingOccurrences(of: "a=mid:1\r\na=sendrecv", with: "a=mid:1\r\na=recvonly"))
    let sendOnly = try #require(sender.negotiatedVideo)
    #expect(sendOnly.canSend && !sendOnly.canReceive)
}

@Test func answerMayRemapOpusAndREDTogetherForSending() throws {
    // Teams was observed answering Opus on 102 with RED kept on 97.
    let remapped = try answer().replacingOccurrences(of: "SAVPF 111 97", with: "SAVPF 102 97")
        .replacingOccurrences(of: "rtpmap:111 ", with: "rtpmap:102 ")
        .replacingOccurrences(of: "fmtp:111 ", with: "fmtp:102 ")
        .replacingOccurrences(of: "rtcp-fb:111 ", with: "rtcp-fb:102 ")
    // RED still naming the offered Opus number is inconsistent within the answer.
    #expect(throws: SwiftRTCError.self) { try RTCSDP(answer: remapped) }
    let consistent = remapped.replacingOccurrences(of: "a=fmtp:97 111/111", with: "a=fmtp:97 102/102")
    let parsed = try RTCSDP(answer: consistent)
    #expect(parsed.opusPayloadType == 102 && parsed.audioREDPayloadType == 97)
    // Receiving keeps the numbers from our offer.
    #expect(parsed.isIncomingOpus(payloadType: 111) && !parsed.isIncomingOpus(payloadType: 102))
    let bothMoved = consistent.replacingOccurrences(of: "SAVPF 102 97", with: "SAVPF 102 98")
        .replacingOccurrences(of: "rtpmap:97 ", with: "rtpmap:98 ").replacingOccurrences(of: "a=fmtp:97 102/102", with: "a=fmtp:98 102/102")
    #expect(try RTCSDP(answer: bothMoved).audioREDPayloadType == 98)
}

@Test func fullPacketTraceDoesNotAnnotateAnEarlierDatagram() throws {
    let engine = try SwiftRTCEngine()
    let offer = try engine.makeOffer()
    func offerValue(_ prefix: String) throws -> String {
        let line = try #require(offer.split(whereSeparator: \.isNewline).first { $0.hasPrefix(prefix) })
        return String(line.dropFirst(prefix.count))
    }

    _ = try engine.applyAnswer(answer(video: false))
    try engine.addRoute(id: 1, remoteAddress: Data([127, 0, 0, 1]), port: 18776, now: 0)
    for now in 1...62 {
        try engine.receive(Data([0x40]), route: 1, now: UInt64(now))
    }
    let check = try RTCSTUN.bindingRequest(transaction: Data(repeating: 7, count: 12),
        localUfrag: "remote12", remoteUfrag: offerValue("a=ice-ufrag:"), remotePassword: offerValue("a=ice-pwd:"),
        tieBreaker: 1, nominate: false, isControlling: false)
    try engine.receive(check, route: 1, now: 63)
    let fullTrace = engine.diagnostics.packetTrace
    #expect(fullTrace.split(separator: " ").count == 64)
    #expect(fullTrace.hasSuffix("+a"))

    for now in 64...96 {
        try engine.receive(check, route: 1, now: UInt64(now))
    }
    #expect(engine.diagnostics.authenticatedSTUNReceived == 34)
    #expect(engine.diagnostics.packetTrace == fullTrace)
}
