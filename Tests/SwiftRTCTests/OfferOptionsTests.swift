import Foundation
import Testing
@testable import SwiftRTC

/// A send-only video endpoint with a plain offer, as an ICE-lite media server expects it.
private func compactConfiguration() -> RTCSession.Configuration {
    var configuration = RTCSession.Configuration(videoEnabled: true, name: "Example", channelLabel: "app-events", h264Profile: .high)
    configuration.h264Level = 0x33
    configuration.receiveCamera = false
    configuration.offerOpusRED = false
    configuration.offerTelephoneEvents = false
    return configuration
}

private func answer(_ offer: String, video: String) -> String {
    offer.replacingOccurrences(of: "a=setup:actpass", with: "a=setup:passive")
        .replacingOccurrences(of: "a=sendonly", with: "a=recvonly")
        .replacingOccurrences(of: "profile-level-id=640033", with: "profile-level-id=\(video)")
        + "a=ice-lite\r\na=candidate:1 1 UDP 1234 127.0.0.1 18776 typ host\r\n"
}

@Test func compactOfferHasOnlyOpusAndASendOnlyHighCamera() throws {
    let offer = try RTCSession(configuration: compactConfiguration()).makeOffer()
    let lines = offer.components(separatedBy: "\r\n")
    #expect(lines.contains("m=audio 9 UDP/TLS/RTP/SAVPF 111"))
    #expect(!offer.contains("red/48000") && !offer.contains("telephone-event"))
    #expect(lines.contains("a=fmtp:107 profile-level-id=640033;packetization-mode=1;level-asymmetry-allowed=1"))
    #expect(!offer.contains("max-fs"))
    let video = try #require(lines.firstIndex { $0.hasPrefix("m=video") })
    let section = lines[video...].prefix { $0 == lines[video] || !$0.hasPrefix("m=") }
    #expect(section.contains("a=sendonly") && !section.contains("a=sendrecv"))
    #expect(lines.contains("s=Example") && lines.contains { $0.hasSuffix(" cname:example") })
}

@Test func defaultOfferKeepsRedTelephoneEventsAndAReceivingCamera() throws {
    let offer = try RTCSession(configuration: .init(videoEnabled: true)).makeOffer()
    #expect(offer.contains("a=rtpmap:97 red/48000/2") && offer.contains("telephone-event"))
    #expect(offer.contains("a=mid:1\r\na=sendrecv"))
    #expect(offer.contains("profile-level-id=42e01f;packetization-mode=1;level-asymmetry-allowed=1;max-fs=3600"))
}

@Test func answerUpToTheOfferedHighLevelIsAccepted() throws {
    let session = try RTCSession(configuration: compactConfiguration())
    let offer = try session.makeOffer()
    _ = try session.applyAnswer(answer(offer, video: "640033"))
    let video = try #require(session.negotiatedVideo)
    #expect(video.canSend && !video.canReceive)
    #expect(video.sendProfileLevelID == "640033")
}

@Test func answerAboveTheOfferedLevelIsNotUsedForVideo() throws {
    var configuration = compactConfiguration()
    configuration.h264Level = 0x28
    let session = try RTCSession(configuration: configuration)
    let offer = try session.makeOffer()
    #expect(offer.contains("profile-level-id=640028"))
    let high = offer.replacingOccurrences(of: "profile-level-id=640028", with: "profile-level-id=640033")
    #expect(throws: SwiftRTCError.self) { try session.applyAnswer(answer(high, video: "640033")) }
}

@Test func simulatedAudioLossDropsTenOfEveryHundredPackets() {
    let receiver = RTCAudioReceiver()
    receiver.simulatedLoss = true
    receiver.passThrough = true
    let packet = Data([0xf8, 0xff, 0xfe])
    var sequences: [UInt64] = []
    for index in 0..<100 {
        let audio = RTCSRTP.Audio(payload: packet, timestamp: UInt32(index * 960), sequence: UInt64(index), ssrc: 9, payloadType: 111)
        receiver.push(audio, now: UInt64(index * 20))
        sequences += receiver.takeReady(now: UInt64(index * 20)).map(\.sequence)
    }
    #expect(sequences.count == 90)
    #expect(Set(0..<100).subtracting(sequences.map(Int.init)) == [6, 18, 32, 33, 51, 67, 68, 69, 80, 94])
}

@Test func peerFeedbackSummarisesLossRoundTripAndRepairRequests() throws {
    var feedback = RTCPeerFeedback()
    #expect(feedback.summary(now: 1_000, videoOctets: 0, videoActive: true) == nil, "The first call only starts the interval")
    // A receiver report with one block about our video: 25 % lost, 12 in all, jitter 900.
    var body = Data(); body.rtc32(77)
    body.rtc32(2); body.append(64); body.rtc24(12); body.rtc32(0); body.rtc32(900); body.rtc32(0); body.rtc32(0)
    feedback.observe(type: 201, reportCount: 1, body: body, audioSSRC: 1, videoSSRC: 2)
    feedback.countNACKs(3); feedback.countPLI()
    let summary = feedback.summary(now: 11_000, videoOctets: 125_000, videoActive: true)
    let line = try #require(summary)
    #expect(line == "video sent 100 kbit/s; video lost 25.0% (12 total), jitter 10 ms, rtt ?; nacks 3, plis 1")
    #expect(feedback.summary(now: 21_000, videoOctets: 125_000, videoActive: false) == nil, "A quiet interval says nothing")
}

@Test func peerFeedbackIsOptIn() throws {
    #expect(RTCSession.Configuration().summarizesPeerFeedback == false)
}

@Test(arguments: [true, false])
func audioNACKCanBeTurnedOff(enabled: Bool) throws {
    let engine = try RTCEngine(videoEnabled: false, audioNACK: enabled)
    let offer = try engine.makeOffer()
    #expect(offer.contains("a=rtcp-fb:111 nack") == enabled)
    // A peer that answers with NACK anyway does not turn repairs on.
    let withNACK = offer.contains("a=rtcp-fb:111 nack") ? offer
        : offer.replacingOccurrences(of: "a=fmtp:111 minptime=10;useinbandfec=1\r\n", with: "a=fmtp:111 minptime=10;useinbandfec=1\r\na=rtcp-fb:111 nack\r\n")
    _ = try engine.applyAnswer(answer(withNACK, video: "640033"))
    #expect(engine.audioRepairsEnabled == enabled)
}
