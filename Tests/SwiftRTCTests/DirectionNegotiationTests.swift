import Foundation
import Testing
@testable import SwiftRTC

@Test(arguments: [false, true])
func directMediaHoldAndResumePreserveEncryptedTransport(answererInitiates: Bool) throws {
    let rtc = try DirectMediaFixture()
    let initiator = answererInitiates ? rtc.answerer : rtc.caller
    let responder = answererInitiates ? rtc.caller : rtc.answerer
    let active = try rtc.exchangeMedia()
    #expect(active.voice.allSatisfy { $0 > 0 })
    #expect(active.video.allSatisfy { $0 > 0 })
    #expect(rtc.connectedEvents == 2)

    let hold = try initiator.makeDirectionOffer(holding: true)
    let holdMedia = try RTCSDP.splitSections(hold.sdp).media
    #expect(try holdMedia.map { try RTCMediaDirection.parse($0) } == [.inactive, .inactive])
    #expect(hold.sdp.contains("a=setup:actpass"))
    #expect(hold.sdp.contains(answererInitiates ? "127.0.0.1 23457 typ host" : "127.0.0.1 23456 typ host"))
    #expect(throws: SwiftRTCError.self) { try initiator.makeDirectionOffer(holding: false) }

    let alteredOffer = hold.sdp.replacingOccurrences(of: "a=fingerprint:sha-256 ", with: "a=fingerprint:sha-256 00:")
    #expect(throws: SwiftRTCError.self) { try responder.prepareDirectionAnswer(alteredOffer, holding: false) }
    let abandoned = try responder.prepareDirectionAnswer(hold.sdp, holding: false)
    #expect(responder.negotiatedVideo?.canSend == true && responder.negotiatedVideo?.canReceive == true)
    #expect(throws: SwiftRTCError.self) { try responder.makeDirectionOffer(holding: false) }
    #expect(throws: SwiftRTCError.self) { try responder.commitDirectionAnswer(id: UUID()) }
    responder.cancelDirectionUpdate(id: abandoned.id)
    #expect(responder.negotiatedVideo?.canSend == true)
    let staged = try responder.prepareDirectionAnswer(hold.sdp, holding: false)
    #expect(staged.peerHolding)
    #expect(throws: SwiftRTCError.self) { try responder.commitDirectionAnswer(id: abandoned.id) }
    try responder.commitDirectionAnswer(id: staged.id)
    let heldAnswer = staged.sdp
    let alteredAnswer = heldAnswer.replacingOccurrences(of: "a=ice-pwd:", with: "a=ice-pwd:changed")
    #expect(throws: SwiftRTCError.self) { try initiator.applyDirectionAnswer(alteredAnswer, id: hold.id) }
    let excessiveAnswer = heldAnswer.replacingOccurrences(of: "a=inactive", with: "a=sendrecv")
    #expect(throws: SwiftRTCError.self) { try initiator.applyDirectionAnswer(excessiveAnswer, id: hold.id) }
    #expect(throws: SwiftRTCError.self) { try initiator.applyDirectionAnswer(heldAnswer, id: UUID()) }
    try initiator.applyDirectionAnswer(heldAnswer, id: hold.id)
    #expect(throws: SwiftRTCError.self) { try responder.prepareDirectionAnswer(hold.sdp, holding: false) }
    #expect(initiator.negotiatedVideo?.canSend == false && responder.negotiatedVideo?.canReceive == false)

    // Keep the hold active past one consent period and continue running both
    // clocks and routing encrypted control packets between the same peers.
    let initiatorBeforeHold = initiator.diagnostics
    let responderBeforeHold = responder.diagnostics
    let blockedFrame = try H264AccessUnit(nalUnits: [Data([0x65, 0x11])], timestamp: 100_000)
    try initiator.sendH264(blockedFrame, now: 1_010)
    try responder.sendH264(blockedFrame, now: 1_010)
    let held = try rtc.exchangeMedia(milliseconds: 35_000)
    #expect(held.voice == [0, 0] && held.video == [0, 0])
    #expect(held.sentAudio == [0, 0])
    #expect(rtc.caller.selectedRoute == 1 && rtc.answerer.selectedRoute == 2)
    #expect(initiator.diagnostics.authenticatedSTUNReceived > initiatorBeforeHold.authenticatedSTUNReceived)
    #expect(responder.diagnostics.authenticatedSTUNReceived > responderBeforeHold.authenticatedSTUNReceived)
    #expect(initiator.diagnostics.incomingRTPAuthenticated == initiatorBeforeHold.incomingRTPAuthenticated)
    #expect(responder.diagnostics.incomingRTPAuthenticated == responderBeforeHold.incomingRTPAuthenticated)

    let canceled = try initiator.makeDirectionOffer(holding: false)
    initiator.cancelDirectionUpdate(id: UUID())
    #expect(throws: SwiftRTCError.self) { try initiator.makeDirectionOffer(holding: false) }
    initiator.cancelDirectionUpdate(id: canceled.id)
    let resume = try initiator.makeDirectionOffer(holding: false)
    let stagedResume = try responder.prepareDirectionAnswer(resume.sdp, holding: false)
    #expect(!stagedResume.peerHolding)
    #expect(responder.negotiatedVideo?.canSend == false)
    try responder.commitDirectionAnswer(id: stagedResume.id)
    let resumedAnswer = stagedResume.sdp
    #expect(throws: SwiftRTCError.self) { try initiator.applyDirectionAnswer(heldAnswer, id: resume.id) }
    #expect(throws: SwiftRTCError.self) { try initiator.applyDirectionAnswer(resumedAnswer, id: canceled.id) }
    try initiator.applyDirectionAnswer(resumedAnswer, id: resume.id)
    #expect(initiator.negotiatedVideo?.canSend == true && responder.negotiatedVideo?.canReceive == true)

    let resumed = try rtc.exchangeMedia()
    #expect(resumed.voice.allSatisfy { $0 > 0 })
    #expect(resumed.video.allSatisfy { $0 > 0 })
    #expect(resumed.audioGaps == 0)
    #expect(rtc.connectedEvents == 2)
    #expect(initiator.diagnostics.dtlsDatagramsReceived == initiatorBeforeHold.dtlsDatagramsReceived)
    #expect(responder.diagnostics.dtlsDatagramsReceived == responderBeforeHold.dtlsDatagramsReceived)
    #expect(rtc.caller.negotiatedSRTPKeyBits == 256 && rtc.answerer.negotiatedSRTPKeyBits == 256)
}

@Test func directionUpdatesPreserveAsymmetricVideoAndRejectedSections() throws {
    let rtc = try DirectMediaFixture(asymmetric: true)
    _ = try rtc.exchangeMedia()
    let hold = try rtc.caller.makeDirectionOffer(holding: true)
    let held = try rtc.answerer.prepareDirectionAnswer(hold.sdp, holding: false)
    try rtc.answerer.commitDirectionAnswer(id: held.id)
    try rtc.caller.applyDirectionAnswer(held.sdp, id: hold.id)
    let resume = try rtc.caller.makeDirectionOffer(holding: false)
    let restored = try rtc.answerer.prepareDirectionAnswer(resume.sdp, holding: false)
    try rtc.answerer.commitDirectionAnswer(id: restored.id)
    try rtc.caller.applyDirectionAnswer(restored.sdp, id: resume.id)

    let sections = try RTCSDP.splitSections(restored.sdp).media
    #expect(sections[0].contains("a=sendrecv"))
    #expect(sections[1].contains("a=recvonly"))
    #expect(sections[2][0].hasPrefix("m=application 0 "))
    #expect(rtc.caller.negotiatedVideo?.canSend == true && rtc.caller.negotiatedVideo?.canReceive == false)
    #expect(rtc.answerer.negotiatedVideo?.canSend == false && rtc.answerer.negotiatedVideo?.canReceive == true)
}

@Test func directPresentationCanStartStopAndRestartOnTheExistingEncryptedCall() throws {
    let rtc = try DirectMediaFixture(simulatePresentationPeer: true)
    let peer = rtc.answerer
    let original = try rtc.exchangeMedia()
    #expect(original.voice.allSatisfy { $0 > 0 } && original.video.allSatisfy { $0 > 0 })
    #expect(peer.screenShareReceiveMID == nil)
    let offer = try rtc.presentationOffer(version: 2)

    let invalidTransport = offer.replacingOccurrences(of: "a=ice-pwd:", with: "a=ice-pwd:wrong")
    #expect(throws: SwiftRTCError.self) { try peer.prepareDirectionAnswer(invalidTransport, holding: false) }
    let invalidChannel = offer.replacingOccurrences(of: "a=group:BUNDLE 0 1 2", with: "a=group:BUNDLE 0 1")
    #expect(throws: SwiftRTCError.self) { try peer.prepareDirectionAnswer(invalidChannel, holding: false) }
    let abandoned = try peer.prepareDirectionAnswer(offer, holding: false)
    #expect(abandoned.changesPresentation)
    #expect(peer.screenShareReceiveMID == nil)
    peer.cancelDirectionUpdate(id: abandoned.id)
    #expect(throws: SwiftRTCError.self) { try peer.commitDirectionAnswer(id: abandoned.id) }
    let start = try peer.prepareDirectionAnswer(offer, holding: false)
    #expect(!start.peerHolding && start.changesPresentation)
    #expect(start.sdp.contains("a=mid:2\r\na=rtcp-mux") && start.sdp.contains("a=recvonly"))
    let committed = try peer.commitDirectionAnswer(id: start.id)
    #expect(committed.presentationMID == "2")
    let active = try rtc.exchangeMedia(sendPresentation: true)
    #expect(active.voice.allSatisfy { $0 > 0 } && active.video.allSatisfy { $0 > 0 })
    #expect(active.presentation > 0)

    let stop = try peer.prepareDirectionAnswer(rtc.presentationOffer(version: 3, rejected: true), holding: false)
    #expect(stop.changesPresentation && stop.sdp.contains("m=video 0"))
    #expect(try peer.commitDirectionAnswer(id: stop.id).presentationMID == nil)
    let stopped = try rtc.exchangeMedia(sendPresentation: true)
    #expect(stopped.voice.allSatisfy { $0 > 0 } && stopped.video.allSatisfy { $0 > 0 })
    #expect(stopped.presentation == 0)
    #expect(throws: SwiftRTCError.self) { try peer.prepareDirectionAnswer(offer, holding: false) }

    let restart = try peer.prepareDirectionAnswer(rtc.presentationOffer(version: 4), holding: false)
    #expect(try peer.commitDirectionAnswer(id: restart.id).presentationMID == "2")
    let resumed = try rtc.exchangeMedia(sendPresentation: true)
    #expect(resumed.presentation > 0 && resumed.audioGaps == 0)

    let inactive = try peer.prepareDirectionAnswer(rtc.presentationOffer(version: 5, inactive: true), holding: false)
    #expect(!inactive.changesPresentation)
    #expect(try peer.commitDirectionAnswer(id: inactive.id).presentationMID == nil)
    #expect(try rtc.exchangeMedia(sendPresentation: true).presentation == 0)
    let activeAgain = try peer.prepareDirectionAnswer(rtc.presentationOffer(version: 6), holding: false)
    #expect(try peer.commitDirectionAnswer(id: activeAgain.id).presentationMID == "2")
    #expect(try rtc.exchangeMedia(sendPresentation: true).presentation > 0)
    #expect(peer.selectedRoute == 2 && peer.negotiatedSRTPKeyBits == 256 && rtc.connectedEvents == 2)
}

@Test func silentCameraExpiresWhileTheEncryptedCallAndStaticPresentationRemainActive() throws {
    let rtc = try DirectMediaFixture(simulatePresentationPeer: true)
    let viewer = rtc.answerer
    #expect(try rtc.exchangeMedia().video[1] > 0)
    let camera = try #require(viewer.diagnostics.currentVideoRecovery.first?.ordinal)
    let start = try viewer.prepareDirectionAnswer(rtc.presentationOffer(version: 2), holding: false)
    #expect(try viewer.commitDirectionAnswer(id: start.id).presentationMID == "2")
    #expect(try rtc.exchangeMedia(sendPresentation: true).presentation > 0)
    let screen = try #require(viewer.diagnostics.currentVideoRecovery.first { $0.ordinal != camera }?.ordinal)
    let handshakePackets = viewer.diagnostics.dtlsDatagramsReceived

    // Let the previously sent frames leave the jitter buffer before checking
    // the silent window. Keep driving audio and RTCP throughout.
    _ = try rtc.exchangeMedia(milliseconds: 200, sendCameras: false)
    let shortPause = try rtc.exchangeMedia(milliseconds: 25_000, sendCameras: false)
    #expect(shortPause.endedVideo == [[], []])
    let quiet = try rtc.exchangeMedia(milliseconds: 11_000, sendCameras: false)
    #expect(quiet.video == [0, 0] && quiet.presentation == 0)
    #expect(quiet.voice.allSatisfy { $0 > 0 } && quiet.audioGaps == 0)
    #expect(quiet.endedVideo[1] == [camera])
    #expect(viewer.diagnostics.currentVideoRecovery.map(\.ordinal) == [screen])
    #expect(viewer.screenShareReceiveMID == "2")

    let resumed = try rtc.exchangeMedia(sendPresentation: true)
    #expect(resumed.video[1] > 0 && resumed.presentation > 0)
    let recovery = viewer.diagnostics.currentVideoRecovery.map(\.ordinal)
    #expect(recovery.count == 2 && recovery.contains(screen) && !recovery.contains(camera))
    #expect(viewer.selectedRoute == 2 && viewer.diagnostics.dtlsDatagramsReceived == handshakePackets)
    #expect(rtc.connectedEvents == 2)
}

@Test(arguments: [false, true])
func directPresentationSenderNegotiatesAnIndependentEncryptedTrack(answererShares: Bool) throws {
    let rtc = try DirectMediaFixture()
    let sender = answererShares ? rtc.answerer : rtc.caller
    let viewer = answererShares ? rtc.caller : rtc.answerer
    _ = try rtc.exchangeMedia()
    #expect(sender.canOfferDirectPresentation)
    let dtlsPackets = sender.diagnostics.dtlsDatagramsReceived
    let start = try sender.makeDirectPresentationOffer(sending: true)
    #expect(sender.screenShareSendProfile == nil && viewer.screenShareReceiveMID == nil)
    let offerSection = try #require(RTCSDP.splitSections(start.sdp).media.last)
    #expect(offerSection.contains("a=sendonly"))
    #expect(offerSection.contains("a=label:applicationsharing-video"))
    #expect(try RTCSDP.splitSections(start.sdp).media.count == 3)
    let answer = try viewer.prepareDirectionAnswer(start.sdp, holding: false)
    #expect(answer.changesPresentation)
    let unrelatedAnswer = answer.sdp.replacingOccurrences(of: "a=ice-ufrag:", with: "a=ice-ufrag:wrong")
    #expect(throws: SwiftRTCError.self) { try sender.applyDirectionAnswer(unrelatedAnswer, id: start.id) }
    #expect(sender.screenShareSendProfile == nil)
    #expect(try sender.applyDirectionAnswer(answer.sdp, id: start.id).presentationSending)
    #expect(try viewer.commitDirectionAnswer(id: answer.id).presentationMID == "2")
    #expect(!viewer.canOfferDirectPresentation)
    let streaming = try rtc.exchangeMedia(presentationSender: answererShares ? 1 : 0)
    #expect(streaming.voice.allSatisfy { $0 > 0 } && streaming.video.allSatisfy { $0 > 0 } && streaming.presentation > 0)

    let stop = try sender.makeDirectPresentationOffer(sending: false)
    let stoppedAnswer = try viewer.prepareDirectionAnswer(stop.sdp, holding: false)
    #expect(try sender.applyDirectionAnswer(stoppedAnswer.sdp, id: stop.id).presentationSending == false)
    #expect(try viewer.commitDirectionAnswer(id: stoppedAnswer.id).presentationMID == nil)
    let stopped = try rtc.exchangeMedia(presentationSender: answererShares ? 1 : 0)
    #expect(stopped.voice.allSatisfy { $0 > 0 } && stopped.video.allSatisfy { $0 > 0 } && stopped.presentation == 0)

    let restart = try sender.makeDirectPresentationOffer(sending: true)
    let newAnswer = try viewer.prepareDirectionAnswer(restart.sdp, holding: false)
    #expect(try sender.applyDirectionAnswer(newAnswer.sdp, id: restart.id).presentationSending)
    #expect(try viewer.commitDirectionAnswer(id: newAnswer.id).presentationMID == "2")
    #expect(try rtc.exchangeMedia(presentationSender: answererShares ? 1 : 0).presentation > 0)
    #expect(sender.diagnostics.dtlsDatagramsReceived == dtlsPackets && rtc.connectedEvents == 2)
}

@Test func audioOnlyEndpointCanDeclinePresentationsWithoutInterruptingTheCall() throws {
    let rtc = try DirectMediaFixture(answererIsAudioOnly: true)
    _ = try rtc.exchangeMedia()
    #expect(!rtc.answerer.canOfferDirectPresentation)
    #expect(rtc.answerer.screenShareReceiveMID == nil)
    let screen = try rtc.caller.makeDirectPresentationOffer(sending: true)
    #expect(throws: SwiftRTCError.self) { try rtc.answerer.prepareDirectionAnswer(screen.sdp, holding: false) }
    rtc.caller.cancelDirectionUpdate(id: screen.id)
    let camera = try rtc.caller.makeDirectCameraOffer()
    #expect(throws: SwiftRTCError.self) { try rtc.answerer.prepareDirectionAnswer(camera.sdp, holding: false) }
    rtc.caller.cancelDirectionUpdate(id: camera.id)
    let media = try rtc.exchangeMedia()
    #expect(media.voice.allSatisfy { $0 > 0 } && media.video == [0, 0] && media.presentation == 0)
    #expect(rtc.connectedEvents == 2)
}

@Test(arguments: [false, true])
func directCameraCanBeAddedAfterAudioWithoutChangingThePresentation(answererEnablesCamera: Bool) throws {
    let rtc = try DirectMediaFixture(startsWithAudio: true)
    let initiator = answererEnablesCamera ? rtc.answerer : rtc.caller
    let responder = answererEnablesCamera ? rtc.caller : rtc.answerer
    let screenSender = answererEnablesCamera ? 0 : 1
    let audio = try rtc.exchangeMedia()
    #expect(audio.voice.allSatisfy { $0 > 0 } && audio.video == [0, 0])
    let screen = try responder.makeDirectPresentationOffer(sending: true)
    let viewing = try initiator.prepareDirectionAnswer(screen.sdp, holding: false)
    #expect(try responder.applyDirectionAnswer(viewing.sdp, id: screen.id).presentationSending)
    #expect(try initiator.commitDirectionAnswer(id: viewing.id).presentationMID == "1")
    let screenOnly = try rtc.exchangeMedia(presentationSender: screenSender, presentationMID: "1")
    #expect(screenOnly.video == [0, 0] && screenOnly.presentation > 0)

    let camera = try initiator.makeDirectCameraOffer()
    let sections = try RTCSDP.splitSections(camera.sdp).media
    #expect(sections[1].contains("a=label:applicationsharing-video") && sections[2].contains("a=label:main-video"))
    #expect(initiator.negotiatedVideo?.canSend == false && responder.negotiatedVideo?.canSend == false)
    let modified = camera.sdp.replacingOccurrences(of: "a=ice-pwd:", with: "a=ice-pwd:wrong")
    #expect(throws: SwiftRTCError.self) { try responder.prepareDirectionAnswer(modified, holding: false) }
    let upgraded = try responder.prepareDirectionAnswer(camera.sdp, holding: false)
    #expect(upgraded.changesCamera && !upgraded.changesPresentation)
    #expect(responder.negotiatedVideo?.canSend == false)
    _ = try initiator.applyDirectionAnswer(upgraded.sdp, id: camera.id)
    #expect(try responder.commitDirectionAnswer(id: upgraded.id).presentationSending)
    let complete = try rtc.exchangeMedia(presentationSender: screenSender, presentationMID: "1")
    #expect(complete.voice.allSatisfy { $0 > 0 } && complete.video.allSatisfy { $0 > 0 } && complete.presentation > 0)
    #expect(initiator.screenShareReceiveMID == "1")

    let off = try initiator.makeDirectCameraOffer(sending: false)
    let offSection = try #require(RTCSDP.splitSections(off.sdp).media.last)
    #expect(offSection.contains("a=mid:2") && offSection.contains("a=recvonly"))
    let offReply = try responder.prepareDirectionAnswer(off.sdp, holding: false, cameraSending: true)
    #expect(try initiator.applyDirectionAnswer(offReply.sdp, id: off.id).cameraSending == false)
    let offUpdate = try responder.commitDirectionAnswer(id: offReply.id)
    #expect(offUpdate.cameraChanged && offUpdate.videoResets.map(\.mid) == ["2"])
    #expect(!responder.canReceiveCamera && responder.negotiatedVideo?.canSend == true && offUpdate.presentationSending)
    let oneCamera = try rtc.exchangeMedia(presentationSender: screenSender, presentationMID: "1")
    let viewer = 1 - screenSender
    #expect(oneCamera.video[viewer] > 0 && oneCamera.video[screenSender] == 0)
    #expect(oneCamera.voice.allSatisfy { $0 > 0 } && oneCamera.presentation > 0)

    let backOn = try initiator.makeDirectCameraOffer()
    let backOnSection = try #require(RTCSDP.splitSections(backOn.sdp).media.last)
    #expect(backOnSection.contains("a=mid:2") && backOnSection.contains("a=sendrecv"))
    let resumeReply = try responder.prepareDirectionAnswer(backOn.sdp, holding: false, cameraSending: true)
    #expect(try initiator.applyDirectionAnswer(resumeReply.sdp, id: backOn.id).cameraSending)
    try responder.commitDirectionAnswer(id: resumeReply.id)
    let resumed = try rtc.exchangeMedia(presentationSender: screenSender, presentationMID: "1")
    #expect(resumed.video.allSatisfy { $0 > 0 } && resumed.presentation > 0)
    #expect(rtc.connectedEvents == 2 && initiator.negotiatedSRTPKeyBits == 256)
}

private final class DirectMediaFixture {
    let caller: NativeRTCSession
    let answerer: NativeRTCSession
    private var now: UInt64 = 10
    private(set) var connectedEvents = 0
    private let opus = Data([0xf8, 0xff, 0xfe])
    private let presentationBase: String?

    init(asymmetric: Bool = false, simulatePresentationPeer: Bool = false, answererIsAudioOnly: Bool = false,
         startsWithAudio: Bool = false) throws {
        caller = try NativeRTCSession(configuration: .init(videoEnabled: !startsWithAudio, dataChannelEnabled: asymmetric,
            receiveOnlySharingVideo: simulatePresentationPeer, reserveSharingSender: simulatePresentationPeer, dataChannelOptional: asymmetric))
        answerer = try NativeRTCSession(configuration: .init(videoEnabled: !answererIsAudioOnly && !startsWithAudio,
            dataChannelEnabled: false, allowsDirectPresentation: !answererIsAudioOnly, allowsDirectCameraUpgrade: !answererIsAudioOnly))
        var offer = withCandidate(try caller.makeOffer(), port: 23456)
        if asymmetric {
            offer = offer.replacingOccurrences(of: "a=mid:1\r\na=sendrecv", with: "a=mid:1\r\na=sendonly")
        }
        presentationBase = simulatePresentationPeer ? offer : nil
        if simulatePresentationPeer {
            let parts = try RTCSDP.splitSections(offer)
            let session = parts.session.map { $0 == "a=group:BUNDLE 0 1 2" ? "a=group:BUNDLE 0 1" : $0 }
            offer = (session + parts.media.dropLast().joined()).joined(separator: "\r\n") + "\r\n"
        }
        caller.retainGatheredLocalDescription(offer)
        let answer = withCandidate(try answerer.answerOffer(offer).sdp, port: 23457)
        answerer.retainGatheredLocalDescription(answer)
        if simulatePresentationPeer {
            // Give the synthetic sender a reserved output; the receiving peer
            // sees only the SDP exchanged by each step of the test.
            let parts = try RTCSDP.splitSections(answer)
            let camera = try #require(parts.media.last)
            let screen = camera.filter { !$0.hasPrefix("a=ssrc:") && !$0.hasPrefix("a=msid:") }.map {
                if $0 == "a=mid:1" { return "a=mid:2" }
                if $0 == "a=sendrecv" { return "a=recvonly" }
                return $0
            }
            let session = parts.session.map { $0 == "a=group:BUNDLE 0 1" ? "a=group:BUNDLE 0 1 2" : $0 }
            _ = try caller.applyAnswer((session + parts.media.joined() + screen + ["a=label:applicationsharing-video"])
                .joined(separator: "\r\n") + "\r\n")
        } else {
            _ = try caller.applyAnswer(answer)
        }
        let loopback = Data([127, 0, 0, 1])
        try caller.addRoute(id: 1, remoteAddress: loopback, port: 23457, now: 0)
        try answerer.addRoute(id: 2, remoteAddress: loopback, port: 23456, now: 0)
    }

    struct Sample {
        var voice = [0, 0]
        var video = [0, 0]
        var sentAudio = [0, 0]
        var audioGaps = 0
        var presentation = 0
        var endedVideo: [[UInt64]] = [[], []]
    }

    func presentationOffer(version: Int, rejected: Bool = false, inactive: Bool = false) throws -> String {
        let parts = try RTCSDP.splitSections(#require(presentationBase))
        var media = parts.media
        if rejected { media[2] = ["m=video 0 UDP/TLS/RTP/SAVPF 107", "a=mid:2", "a=inactive"] }
        if inactive { media[2] = media[2].map { $0 == "a=sendrecv" ? "a=inactive" : $0 } }
        let session = parts.session.map { line in
            if line.hasPrefix("o=") { return "o=- 1 \(version) IN IP4 0.0.0.0" }
            return rejected && line == "a=group:BUNDLE 0 1 2" ? "a=group:BUNDLE 0 1" : line
        }
        return (session + media.joined()).joined(separator: "\r\n") + "\r\n"
    }

    func exchangeMedia(milliseconds: UInt64 = 1_000, sendPresentation: Bool = false, presentationSender: Int? = nil,
                       presentationMID: String = "2", sendCameras: Bool = true) throws -> Sample {
        var sample = Sample()
        let peers = [caller, answerer]
        for _ in 0..<(milliseconds / 10) {
            for (index, peer) in peers.enumerated() {
                try peer.tick(now: now)
                for event in peer.takeEvents() {
                    switch event {
                    case .datagram(_, let packet): try peers[1 - index].receive(packet, route: 2 - index, now: now)
                    case .connected: connectedEvents += 1
                    case .opus(let packet, _) where packet == opus: sample.voice[index] += 1
                    case .opusGap: sample.audioGaps += 1
                    case .h264(_, _, let mid, _, _) where mid == presentationMID: sample.presentation += 1
                    case .h264: sample.video[index] += 1
                    case .remoteVideoEnded(_, _, let ordinal): sample.endedVideo[index].append(ordinal)
                    default: break
                    }
                }
                if connectedEvents == 2, now.isMultiple(of: 20) {
                    if try peer.sendOpusIfNegotiated(opus, timestamp: now * 48, now: now, sourceID: nil) {
                        sample.sentAudio[index] += 1
                    }
                    let camera = sendCameras && peer.negotiatedVideo?.canSend == true
                    let screen = index == 0 && sendPresentation || index == presentationSender && peer.screenShareSendProfile != nil
                    if now.isMultiple(of: 100), camera || screen {
                        let frame = try H264AccessUnit(nalUnits: [Data([0x65, 0x11])], timestamp: UInt32(now * 90))
                        if camera { try peer.sendH264(frame, now: now) }
                        if screen { try peer.sendScreenShare(frame, now: now) }
                    }
                }
            }
            now += 10
        }
        return sample
    }
}
