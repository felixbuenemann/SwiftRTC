import Foundation
import Testing
@testable import SwiftRTC

private func answerWithoutRemoteVideoFeedback() throws -> String {
    let offer = try RTCSDP.offer(ufrag: "remote12", password: String(repeating: "p", count: 24),
        fingerprint: Data(repeating: 0xaa, count: 32), ssrc: 123, videoSSRC: 456, dataChannelEnabled: false)
    return offer.split(whereSeparator: \.isNewline).filter { !$0.hasPrefix("a=rtcp-fb:") }.joined(separator: "\r\n")
        .replacingOccurrences(of: "a=setup:actpass", with: "a=setup:passive")
        + "\r\na=candidate:1 1 UDP 1234 127.0.0.1 18776 typ host\r\n"
}

@Test func absentRemoteFeedbackDoesNotDisableLocalOfferReceiveFeedbackOrEnableSendFeedback() throws {
    let text = try answerWithoutRemoteVideoFeedback()
    #expect(!text.contains("a=rtcp-fb:"))
    let remote = try RTCSDP(answer: text, dataChannelOffered: false)
    let video = try #require(remote.videos.first)
    #expect(!video.nack && !video.pli)
    #expect(video.receiveNACK && video.receivePLI)
    let receiver = RTCH264Receiver(ssrc: 9, video: video)
    #expect(receiver.nackEnabled && receiver.pliEnabled)
    let session = try NativeRTCSession(configuration: .init(videoEnabled: true, dataChannelEnabled: false))
    let local = try session.makeOffer()
    #expect(local.contains("a=rtcp-fb:107 nack\r\n") && local.contains("a=rtcp-fb:107 nack pli\r\n"))
    _ = try session.applyAnswer(text)
    let send = try #require(session.negotiatedVideo)
    #expect(send.canSend && send.canReceive && !send.sendNACK && !send.sendPLI)
    // The answer bytes are not augmented with fabricated receive-feedback lines.
    #expect(!text.contains("a=rtcp-fb:"))
    let sendOnlyAnswer = text.replacingOccurrences(of: "a=mid:1\r\na=sendrecv", with: "a=mid:1\r\na=recvonly")
    let sendOnly = try #require(RTCSDP(answer: sendOnlyAnswer, dataChannelOffered: false).videos.first)
    #expect(!sendOnly.receiveNACK && !sendOnly.receivePLI)
}

@Test func noRemoteFeedbackStillAllowsTimelyNACKRepairAcrossRollover() throws {
    let description = try #require(RTCSDP(answer: answerWithoutRemoteVideoFeedback(), dataChannelOffered: false).videos.first)
    let receiver = RTCH264Receiver(ssrc: 9, video: description)
    let unit = try H264AccessUnit(nalUnits: [Data([0x65]) + Data(repeating: 0x11, count: 2900)], timestamp: 90000)
    let payloads = try H264Packetizer.packetize(unit, maximumPayloadBytes: 1000)
    func packet(_ position: Int) -> RTCSRTP.Audio {
        .init(payload: payloads[position].data, timestamp: unit.timestamp, sequence: 65534 + UInt64(position),
              ssrc: 9, payloadType: 107, marker: payloads[position].marker)
    }
    receiver.push(packet(0), now: 0); receiver.push(packet(2), now: 1)
    #expect(receiver.takeReady(now: 20).isEmpty)
    #expect(receiver.takeNacks(now: 11) == [65535])
    receiver.push(packet(1), now: 15)
    #expect(receiver.takeReady(now: 21) == [unit])
    #expect(!receiver.takePLI(now: 21) && !receiver.isWaitingForKeyFrame)
}

@Test func noRemoteFeedbackLossRetriesPLIWithoutLaterPacketsAndStopsAfterRecentPacketWindow() throws {
    let description = try #require(RTCSDP(answer: answerWithoutRemoteVideoFeedback(), dataChannelOffered: false).videos.first)
    let receiver = RTCH264Receiver(ssrc: 9, video: description)
    receiver.push(.init(payload: Data([0x65, 1]), timestamp: 0, sequence: 10, ssrc: 9, payloadType: 107, marker: true), now: 0)
    #expect(receiver.takeReady(now: 20).count == 1)
    receiver.push(.init(payload: Data([0x5c, 0x81, 1]), timestamp: 3000, sequence: 11, ssrc: 9, payloadType: 107), now: 33)
    receiver.push(.init(payload: Data([0x5c, 0x41, 3]), timestamp: 3000, sequence: 13, ssrc: 9, payloadType: 107, marker: true), now: 34)
    #expect(receiver.takeNacks(now: 44) == [12])
    #expect(receiver.takeNacks(now: 74) == [12])
    #expect(receiver.takeReady(now: 133).isEmpty && receiver.isWaitingForKeyFrame)
    #expect(receiver.takePLI(now: 133))
    #expect(receiver.nextDeadline == 633)
    // A lost first PLI/IDR response is retried without a new RTP packet.
    #expect(receiver.takePLI(now: 633))
    #expect(!receiver.takePLI(now: 634))
    var requests = 2
    while let next = receiver.nextDeadline {
        guard requests < 12 else { Issue.record("Unbounded idle PLI retries"); return }
        #expect(receiver.takePLI(now: next)); requests += 1
    }
    #expect(requests == 10 && receiver.nextDeadline == nil)
    #expect(!receiver.takePLI(now: 7000))
    // New video permits recovery again, and a completed IDR cancels the retry.
    receiver.push(.init(payload: Data([0x65, 2]), timestamp: 6000, sequence: 14, ssrc: 9, payloadType: 107, marker: true), now: 7001)
    #expect(receiver.takeReady(now: 7021).count == 1)
    #expect(!receiver.takePLI(now: 7021) && receiver.nextDeadline == nil)
}

@Test func delayedRecoveryTimerPastRecentPacketWindowDoesNotSpin() throws {
    let description = try #require(RTCSDP(answer: answerWithoutRemoteVideoFeedback(), dataChannelOffered: false).videos.first)
    let receiver = RTCH264Receiver(ssrc: 9, video: description)
    receiver.push(.init(payload: Data([0x41, 1]), timestamp: 0, sequence: 1, ssrc: 9, payloadType: 107, marker: true), now: 0)
    #expect(receiver.takeReady(now: 20).isEmpty)
    #expect(receiver.takePLI(now: 20))
    #expect(!receiver.takePLI(now: 6000))
    #expect(receiver.nextDeadline == nil)
}

@Test func videoDeadlineTracksFrameCompletionAndChangingFeedbackEligibility() throws {
    let receiver = RTCH264Receiver(ssrc: 9, nack: true, pli: true)
    func packet(_ sequence: UInt64, _ time: UInt32, _ payload: [UInt8], marker: Bool = false) -> RTCSRTP.Audio {
        .init(payload: Data(payload), timestamp: time, sequence: sequence, ssrc: 9, payloadType: 107, marker: marker)
    }

    #expect(receiver.nextDeadline == nil)
    receiver.push(packet(1, 0, [0x65, 1], marker: true), now: 0)
    #expect(receiver.nextDeadline == 20 && receiver.nextDeadline == 20)
    #expect(receiver.takeReady(now: 20).count == 1)
    #expect(receiver.nextDeadline == nil)

    receiver.push(packet(2, 3000, [0x5c, 0x81, 1]), now: 30)
    receiver.push(packet(4, 3000, [0x5c, 0x41, 3], marker: true), now: 31)
    #expect(receiver.nextDeadline == 41)
    receiver.nackEnabled = false
    #expect(receiver.nextDeadline == 130)
    receiver.nackEnabled = true
    #expect(receiver.nextDeadline == 41)
    #expect(receiver.takeNacks(now: 41) == [3])
    #expect(receiver.nextDeadline == 71)
    receiver.push(packet(3, 3000, [0x5c, 0x01, 2]), now: 44)
    #expect(receiver.nextDeadline == 30)
    #expect(receiver.takeReady(now: 44).count == 1)
    #expect(receiver.nextDeadline == nil)
}

@Test func rtcEmitsReadyOpusBeforeSimultaneouslyReadyVideo() throws {
    let engine = try SwiftRTCEngine(videoEnabled: true, dataChannelEnabled: false)
    _ = try engine.applyAnswer(answerWithoutRemoteVideoFeedback())
    let key = Data(repeating: 3, count: 32), salt = Data(repeating: 5, count: 12)
    let sender = try RTCSRTP(masterKey: key, masterSalt: salt)
    let receiver = try RTCSRTP(masterKey: key, masterSalt: salt)
    let audio = try sender.protectAudio(payload: Data([0xf8, 0xff, 0xfe]), payloadType: 111, ssrc: 12, timestamp: 0, index: 1)
    let video = try sender.protectAudio(payload: Data([0x65, 1]), payloadType: 107, ssrc: 9, timestamp: 0, index: 1,
                                        marker: true, extensions: try RTCSRTP.HeaderExtensions([1: Data("1".utf8)]))
    try engine.receiveMediaRTP(video, using: receiver, now: 0)
    try engine.receiveMediaRTP(audio, using: receiver, now: 0)
    try engine.tick(now: 19)
    #expect(engine.takeEvents().isEmpty)
    try engine.tick(now: 20)
    let media = engine.takeEvents().compactMap { event -> String? in
        switch event {
        case .opus: "audio"
        case .h264: "video"
        default: nil
        }
    }
    #expect(media == ["audio", "video"])
    #expect(engine.nextDeadline == nil)
}
