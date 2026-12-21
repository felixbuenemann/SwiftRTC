import Foundation
import Testing
@testable import SwiftRTC

private let loopback = Data([127, 0, 0, 1])

func withCandidate(_ description: String, port: UInt16) -> String {
    let lines = description.components(separatedBy: "\r\n")
    let audio = lines.firstIndex(where: { $0.hasPrefix("m=audio ") })!
    var result = lines
    result.insert("a=candidate:1 1 UDP 2130706431 127.0.0.1 \(port) typ host", at: audio + 1)
    return result.joined(separator: "\r\n")
}

@Test func directAnswerNegotiatesOfferPayloadsAndRejectsUnsupportedSectionsInPlace() throws {
    let caller = try NativeRTCSession(configuration: .init(videoEnabled: true, additionalReceiveVideoSections: 1))
    let offer = withCandidate(try caller.makeOffer(), port: 23456)
        .replacingOccurrences(of: "a=group:BUNDLE 0 1 2 3", with: "a=group:BUNDLE voice camera secondary data")
        .replacingOccurrences(of: "a=mid:0\r\n", with: "a=mid:voice\r\n")
        .replacingOccurrences(of: "a=mid:1\r\n", with: "a=mid:camera\r\n")
        .replacingOccurrences(of: "a=mid:2\r\n", with: "a=mid:secondary\r\n")
        .replacingOccurrences(of: "a=mid:3\r\n", with: "a=mid:data\r\n")
        .replacingOccurrences(of: "m=audio 9 UDP/TLS/RTP/SAVPF 111 ", with: "m=audio 9 UDP/TLS/RTP/SAVPF 112 ")
        .replacingOccurrences(of: ":111 ", with: ":112 ")
        .replacingOccurrences(of: "111/111", with: "112/112")
        .replacingOccurrences(of: " 107\r\n", with: " 99\r\n")
        .replacingOccurrences(of: ":107 ", with: ":99 ")
        .replacingOccurrences(of: "a=mid:camera\r\na=sendrecv", with: "a=mid:camera\r\na=sendonly")
    let callee = try NativeRTCSession(configuration: .init(videoEnabled: true))
    let result = try callee.answerOffer(offer)
    let parsed = try RTCSDP.splitSections(result.sdp)
    #expect(parsed.session.contains("a=group:BUNDLE voice camera"))
    #expect(parsed.media.map { $0[0] } == [
        "m=audio 9 UDP/TLS/RTP/SAVPF 112 97 126 125",
        "m=video 9 UDP/TLS/RTP/SAVPF 99",
        "m=video 0 UDP/TLS/RTP/SAVPF 99",
        "m=application 0 UDP/DTLS/SCTP webrtc-datachannel"
    ])
    #expect(parsed.media[1].contains("a=recvonly"))
    #expect(!parsed.media[1].contains { $0.hasPrefix("a=ssrc:") })
    #expect(parsed.media[0].contains("a=setup:active") && !result.sdp.contains("a=candidate:"))
    #expect(result.candidates.map(\.port) == [23456])
    #expect(callee.negotiatedVideo?.canReceive == true && callee.negotiatedVideo?.canSend == false)
    #expect(throws: SwiftRTCError.self) { try callee.answerOffer(offer) }
}

@Test func directAnswerSeparatesPresentationFromCameraWhenThePayloadTypeIsShared() throws {
    let identity = try RTCIdentity()
    let offer = try RTCSDP.offer(ufrag: "directPeer", password: String(repeating: "a", count: 24),
        fingerprint: identity.fingerprint, ssrc: 201, videoSSRC: 202, dataChannelEnabled: false,
        receiveOnlySharingVideo: true, sharingSenderSSRC: 203)
    func answer(_ offer: String, camera: UInt32? = 205, presentation: Bool = true) throws -> RTCSDP.OfferAnswer {
        try RTCSDP.answer(to: withCandidate(offer, port: 23456), ufrag: "directLocal",
            password: String(repeating: "b", count: 24), fingerprint: identity.fingerprint,
            audioSSRC: 204, videoSSRC: camera, h264Profile: .baseline, allowsDirectPresentation: presentation)
    }
    let negotiated = try answer(offer)
    let media = try RTCSDP.splitSections(negotiated.sdp).media
    #expect(negotiated.cameraMID == "1" && negotiated.sharingMID == "2")
    #expect(media[2].contains("a=recvonly") && !media[2].contains { $0.hasPrefix("a=ssrc:") })
    let screen = RTCSRTP.Audio(payload: Data(), timestamp: 0, sequence: 0, ssrc: 203, payloadType: 107)
    let camera = RTCSRTP.Audio(payload: Data(), timestamp: 0, sequence: 0, ssrc: 202, payloadType: 107)
    #expect(negotiated.remote.incomingVideo(for: screen)?.mid == "2")
    #expect(negotiated.remote.incomingVideo(for: camera)?.mid == "1")
    let colliding = try answer(offer.replacingOccurrences(of: "a=ssrc:203 ", with: "a=ssrc:202 "))
    #expect(colliding.cameraMID == "1" && colliding.sharingMID == nil)
    let onlyShare = try answer(offer.replacingOccurrences(of: "a=mid:1\r\na=sendrecv", with: "a=mid:1\r\na=inactive"))
    #expect(onlyShare.cameraMID == nil && onlyShare.sharingMID == "2")
    let withoutCamera = try answer(offer, camera: nil)
    #expect(withoutCamera.cameraMID == nil && withoutCamera.sharingMID == "2")
    #expect(try RTCSDP.splitSections(withoutCamera.sdp).media[1][0].hasPrefix("m=video 0 "))
    let audioOnly = try answer(offer, camera: nil, presentation: false)
    #expect(audioOnly.cameraMID == nil && audioOnly.sharingMID == nil && audioOnly.remote.videos.isEmpty)
}

@Test func directAnswerInheritsBundleTagAndRejectsVideoWithNoCompatibleCodec() throws {
    let caller = try NativeRTCSession(configuration: .init(videoEnabled: true, dataChannelEnabled: false))
    let offer = withCandidate(try caller.makeOffer(), port: 23456)
    let parts = try RTCSDP.splitSections(offer)
    let transportPrefixes = ["a=ice-ufrag:", "a=ice-pwd:", "a=fingerprint:", "a=setup:", "a=candidate:"]
    let audio = parts.media[0].filter { line in !transportPrefixes.contains { line.hasPrefix($0) } }
    let camera = parts.media[1].map {
        $0 == "a=rtpmap:107 H264/90000" ? "a=rtpmap:107 VP8/90000" : $0
    } + parts.media[0].filter { $0.hasPrefix("a=candidate:") }
    let session = parts.session.map { $0 == "a=group:BUNDLE 0 1" ? "a=group:BUNDLE 1 0" : $0 }
    let bundled = (session + camera + audio).joined(separator: "\r\n") + "\r\n"
    let callee = try NativeRTCSession(configuration: .init(videoEnabled: true))
    let result = try callee.answerOffer(bundled)
    let parsed = try RTCSDP.splitSections(result.sdp)
    #expect(parsed.session.contains("a=group:BUNDLE 0"))
    #expect(parsed.media[0][0] == "m=video 0 UDP/TLS/RTP/SAVPF 107")
    #expect(parsed.media[1][0].hasPrefix("m=audio 9 "))
    #expect(result.candidates.map(\.port) == [23456])
    #expect(callee.negotiatedVideo?.canReceive == false)
}

@Test func directAnswerCanRetryAfterInvalidOfferAndConnectBidirectionalMedia() throws {
    let caller = try NativeRTCSession(configuration: .init(videoEnabled: true, dataChannelEnabled: false))
    let callee = try NativeRTCSession(configuration: .init(videoEnabled: true, dataChannelEnabled: false))
    let offer = withCandidate(try caller.makeOffer(), port: 23456)
    #expect(throws: SwiftRTCError.self) {
        try callee.answerOffer(offer.replacingOccurrences(of: "a=mid:1\r\n", with: "a=mid:0\r\n"))
    }
    let answer = try callee.answerOffer(offer).sdp
    _ = try caller.applyAnswer(withCandidate(answer, port: 23457))
    try caller.addRoute(id: 1, remoteAddress: loopback, port: 23457, now: 0)
    try callee.addRoute(id: 2, remoteAddress: loopback, port: 23456, now: 0)

    let camera = try H264AccessUnit(nalUnits: [Data([0x65, 0x11])], timestamp: 9_000)
    var callerMedia = false, calleeMedia = false
    var audioAtCaller = 0, audioAtCallee = 0, videoAtCaller = 0, videoAtCallee = 0
    let opus = Data([0xf8, 0xff, 0xfe])
    for now in stride(from: UInt64(10), through: 2_500, by: 10) {
        try caller.tick(now: now)
        try callee.tick(now: now)
        for event in caller.takeEvents() {
            switch event {
            case .datagram(_, let packet): try callee.receive(packet, route: 2, now: now)
            case .connected: callerMedia = true
            case .opus(let packet, _) where packet == opus: audioAtCaller += 1
            case .h264(let unit, _, let mid, _, _) where unit == camera && mid == "1": videoAtCaller += 1
            default: break
            }
        }
        for event in callee.takeEvents() {
            switch event {
            case .datagram(_, let packet): try caller.receive(packet, route: 1, now: now)
            case .connected: calleeMedia = true
            case .opus(let packet, _) where packet == opus: audioAtCallee += 1
            case .h264(let unit, _, let mid, _, _) where unit == camera && mid == "1": videoAtCallee += 1
            default: break
            }
        }
        if callerMedia && calleeMedia && now.isMultiple(of: 20) {
            try caller.sendOpus(opus, timestamp: now * 48, now: now)
            try callee.sendOpus(opus, timestamp: now * 48, now: now)
            if now.isMultiple(of: 200) {
                try caller.sendH264(camera, now: now)
                try callee.sendH264(camera, now: now)
            }
        }
        if min(audioAtCaller, audioAtCallee, videoAtCaller, videoAtCallee) > 0 { break }
    }
    #expect(callerMedia && calleeMedia)
    #expect(caller.negotiatedSRTPKeyBits == 256 && callee.negotiatedSRTPKeyBits == 256)
    #expect(min(audioAtCaller, audioAtCallee, videoAtCaller, videoAtCallee) > 0)
}

enum UnavailableDataScenario: CaseIterable { case rejected, unsupportedRole, timesOut }

@Test(arguments: RTCMediaDirection.allCases)
func encryptedOpusFollowsTheNegotiatedDirections(_ remoteDirection: RTCMediaDirection) throws {
    let configuration = NativeRTCSession.Configuration(videoEnabled: false, dataChannelEnabled: false)
    let caller = try NativeRTCSession(configuration: configuration)
    let callee = try NativeRTCSession(configuration: configuration)
    let offer = withCandidate(try caller.makeOffer(), port: 23456)
    let answer = try callee.answerOffer(offer).sdp
        .replacingOccurrences(of: "a=sendrecv\r\n", with: "a=\(remoteDirection.rawValue)\r\n")
    _ = try caller.applyAnswer(withCandidate(answer, port: 23457))
    try caller.addRoute(id: 1, remoteAddress: loopback, port: 23457, now: 0)
    try callee.addRoute(id: 2, remoteAddress: loopback, port: 23456, now: 0)

    let opus = Data([0xf8, 0xff, 0xfe])
    var callerConnected = false, calleeConnected = false
    var callerSent = false, callerHeard = false, calleeHeard = false
    for now in stride(from: UInt64(10), through: 1_500, by: 10) {
        try caller.tick(now: now)
        try callee.tick(now: now)
        for event in caller.takeEvents() {
            switch event {
            case .connected: callerConnected = true
            case .datagram(_, let packet): try callee.receive(packet, route: 2, now: now)
            case .opus(let packet, _) where packet == opus: callerHeard = true
            default: break
            }
        }
        for event in callee.takeEvents() {
            switch event {
            case .connected: calleeConnected = true
            case .datagram(_, let packet): try caller.receive(packet, route: 1, now: now)
            case .opus(let packet, _) where packet == opus: calleeHeard = true
            default: break
            }
        }
        if callerConnected && calleeConnected && now.isMultiple(of: 20) {
            let sent = try caller.sendOpusIfNegotiated(opus, timestamp: now * 48, now: now, sourceID: nil)
            callerSent = callerSent || sent
            // Deliberately send from the fixture in every case to exercise the receive gate.
            try callee.sendOpus(opus, timestamp: now * 48, now: now)
        }
    }
    #expect(callerConnected && calleeConnected)
    #expect(callerSent == remoteDirection.receives)
    #expect(calleeHeard == remoteDirection.receives)
    #expect(callerHeard == remoteDirection.sends)
    #expect(caller.diagnostics.incomingRTPAuthenticated > 0)
}

@Test(arguments: UnavailableDataScenario.allCases) func optionalDataFailureKeepsAudioAndVideoConnected(_ scenario: UnavailableDataScenario) throws {
    let caller = try NativeRTCSession(configuration: .init(videoEnabled: true, dataChannelOptional: true))
    let callee = try NativeRTCSession(configuration: .init(videoEnabled: true, dataChannelEnabled: false))
    let offer = withCandidate(try caller.makeOffer(), port: 23456)
    let remoteOffer = scenario == .timesOut ? offer.replacingOccurrences(of: "a=setup:actpass", with: "a=setup:active") : offer
    var answer = try callee.answerOffer(remoteOffer).sdp
    if scenario != .rejected {
        // The peer negotiates the data media section but its application never
        // answers SCTP. ICE and media still belong to the same working peer.
        answer = answer.replacingOccurrences(of: "a=group:BUNDLE 0 1\r\n", with: "a=group:BUNDLE 0 1 2\r\n")
            .replacingOccurrences(of: "m=application 0 ", with: "m=application 9 ") + "a=sctp-port:5000\r\na=max-message-size:65536\r\n"
    }
    _ = try caller.applyAnswer(withCandidate(answer, port: 23457))
    try caller.addRoute(id: 1, remoteAddress: loopback, port: 23457, now: 0)
    try callee.addRoute(id: 2, remoteAddress: loopback, port: 23456, now: 0)

    let opus = Data([0xf8, 0xff, 0xfe])
    let frame = try H264AccessUnit(nalUnits: [Data([0x65, 0x11])], timestamp: 9_000)
    var unavailableAt: UInt64?, sent = false, audioDecoded = false, videoReceived = false
    for now in stride(from: UInt64(10), through: 60_000, by: 10) {
        try caller.tick(now: now)
        try callee.tick(now: now)
        for event in caller.takeEvents() {
            switch event {
            case .datagram(_, let packet): try callee.receive(packet, route: 2, now: now)
            case .channelUnavailable: unavailableAt = now
            default: break
            }
        }
        for event in callee.takeEvents() {
            switch event {
            case .datagram(_, let packet): try caller.receive(packet, route: 1, now: now)
            case .opus(let packet, _) where packet == opus: audioDecoded = true
            case .h264(let unit, _, _, _, _) where unit == frame: videoReceived = true
            default: break
            }
        }
        if unavailableAt != nil && caller.diagnostics.dtlsConnected && callee.diagnostics.dtlsConnected && !sent {
            sent = true
            try caller.sendOpus(opus, timestamp: now * 48, now: now)
            try caller.sendH264(frame, now: now)
        }
        if audioDecoded && videoReceived { break }
    }
    let failureTime = try #require(unavailableAt)
    #expect((failureTime > 10_000) == (scenario == .timesOut))
    #expect(audioDecoded && videoReceived && !caller.diagnostics.dataChannelReady)
}

@Test func meetingAnswerKeepsSeparateGalleryAndSharingSectionsAndUsesOfferedRTXPayload() throws {
    let mixer = try NativeRTCSession(configuration: .init(videoEnabled: true, additionalReceiveVideoSections: 3,
        additionalSendReceiveVideoSections: 2, receiveVideoRTX: true, receiveOnlySharingVideo: true, reserveSharingSender: true))
    let offer = withCandidate(try mixer.makeOffer(), port: 23456)
        .replacingOccurrences(of: "a=mid:1\r\na=sendrecv", with: "a=mid:1\r\na=sendonly")
        .replacingOccurrences(of: "107 99", with: "107 118")
        .replacingOccurrences(of: ":99 ", with: ":118 ")
    let callee = try NativeRTCSession(configuration: .init(videoEnabled: true, additionalReceiveVideoSections: 1,
        receiveVideoRTX: true, receiveOnlySharingVideo: true, advertiseDataWireSSRC: true, reserveSharingSender: true))
    let result = try callee.answerMeetingOffer(offer)
    let parsed = try RTCSDP.splitSections(result.sdp)
    #expect(parsed.session.contains("a=group:BUNDLE 0 1 2 5 6"))
    #expect(parsed.media.map { $0[0] } == [
        "m=audio 9 UDP/TLS/RTP/SAVPF 111 97 126 125",
        "m=video 9 UDP/TLS/RTP/SAVPF 107 118",
        "m=video 9 UDP/TLS/RTP/SAVPF 107 118",
        "m=video 0 UDP/TLS/RTP/SAVPF 107",
        "m=video 0 UDP/TLS/RTP/SAVPF 107",
        "m=video 9 UDP/TLS/RTP/SAVPF 107 118",
        "m=application 9 UDP/DTLS/SCTP webrtc-datachannel",
    ])
    #expect(parsed.media[1].contains("a=recvonly"))
    #expect(parsed.media[2].contains("a=sendrecv"))
    #expect(parsed.media[2].contains("a=fmtp:118 apt=107"))
    #expect(parsed.media[5].contains("a=label:applicationsharing-video"))
    #expect(parsed.media[6].contains("a=sctp-port:5000"))
    #expect(callee.negotiatedVideo?.canSend == true && callee.negotiatedVideo?.canReceive == true)
    #expect(callee.screenShareSendProfile != nil)
    #expect(result.candidates.map(\.port) == [23456])

    let activePeer = try NativeRTCSession(configuration: .init(videoEnabled: true))
    let reversed = try activePeer.answerMeetingOffer(offer.replacingOccurrences(of: "a=setup:actpass", with: "a=setup:active"))
    let reversedSDP = try RTCSDP.splitSections(reversed.sdp)
    #expect(reversedSDP.media[0].contains("a=setup:passive"))
    #expect(reversedSDP.media.last?.first == "m=application 0 UDP/DTLS/SCTP webrtc-datachannel")
    #expect(activePeer.negotiatedVideo?.canReceive == true)
}

@Test func meetingAnswerReceivesEncryptedCameraAndPresentationOnDifferentMIDs() throws {
    let mixer = try NativeRTCSession(configuration: .init(videoEnabled: true, dataChannelEnabled: false,
        additionalReceiveVideoSections: 1, receiveOnlySharingVideo: true, reserveSharingSender: true))
    let callee = try NativeRTCSession(configuration: .init(videoEnabled: true, dataChannelEnabled: false,
        additionalReceiveVideoSections: 1, receiveOnlySharingVideo: true))
    let offer = withCandidate(try mixer.makeOffer(), port: 23456)
    let answer = try callee.answerMeetingOffer(offer).sdp
    _ = try mixer.applyAnswer(withCandidate(answer, port: 23457))
    try mixer.addRoute(id: 1, remoteAddress: loopback, port: 23457, now: 0)
    try callee.addRoute(id: 2, remoteAddress: loopback, port: 23456, now: 0)
    let camera = try H264AccessUnit(nalUnits: [Data([0x65, 0x11])], timestamp: 9_000)
    let presentation = try H264AccessUnit(nalUnits: [Data([0x65, 0x22])], timestamp: 9_000)
    let opus = Data([0xf8, 0xff, 0xfe])
    var mixerConnected = false, calleeConnected = false, audio = false, sent = false
    var receivedMIDs: [String: H264AccessUnit] = [:]
    for now in stride(from: UInt64(10), through: 2_500, by: 10) {
        try mixer.tick(now: now)
        try callee.tick(now: now)
        for event in mixer.takeEvents() {
            switch event {
            case .datagram(_, let packet): try callee.receive(packet, route: 2, now: now)
            case .connected: mixerConnected = true
            default: break
            }
        }
        for event in callee.takeEvents() {
            switch event {
            case .datagram(_, let packet): try mixer.receive(packet, route: 1, now: now)
            case .connected: calleeConnected = true
            case .opus(let packet, _) where packet == opus: audio = true
            case .h264(let frame, _, let mid, _, _): receivedMIDs[mid] = frame
            default: break
            }
        }
        if mixerConnected && calleeConnected && !sent {
            sent = true
            try mixer.sendOpus(opus, timestamp: now * 48, now: now)
            try mixer.sendH264(camera, now: now)
            try mixer.sendScreenShare(presentation, now: now)
        }
        if audio && receivedMIDs.count == 2 { break }
    }
    #expect(audio)
    #expect(callee.negotiatedSRTPKeyBits == 256)
    #expect(receivedMIDs == ["1": camera, "3": presentation])
    let outgoing = mixer.mediaHealth(now: 2_500)
    let incoming = callee.mediaHealth(now: 2_500)
    #expect(outgoing.audioSent.packets == 1 && outgoing.audioSent.octets == opus.count)
    #expect(outgoing.cameraSent.packets == 1 && outgoing.cameraSent.frames == 1)
    #expect(outgoing.screenSent?.packets == 1 && outgoing.screenSent?.frames == 1)
    #expect(outgoing.cameraSent.octets == 2 && outgoing.screenSent?.octets == 2)
    #expect(incoming.audioReceived.expected == 1 && incoming.audioReceived.received == 1)
    #expect(incoming.audioReceived.jitterMilliseconds == nil)
    #expect(Set(incoming.videoReceived.map(\.mid)) == ["1", "3"])
    #expect(incoming.videoReceived.allSatisfy {
        $0.reception.expected == 1 && $0.reception.received == 1 && $0.reception.jitterMilliseconds == nil
    })
}
