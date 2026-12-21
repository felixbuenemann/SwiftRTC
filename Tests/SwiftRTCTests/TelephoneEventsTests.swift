import Foundation
import Testing
@testable import SwiftRTC

@Test func offersTelephoneEventsAndOnlyAnswersValidOfferedRates() throws {
    let fingerprint = Data(repeating: 0xab, count: 32)
    let offer = try RTCSDP.offer(ufrag: "origin12", password: String(repeating: "b", count: 24),
                                 fingerprint: fingerprint, ssrc: 456, dataChannelEnabled: false)
        + "a=candidate:1 1 UDP 1234 127.0.0.1 12345 typ host\r\n"
    #expect(offer.contains("a=rtpmap:126 telephone-event/48000"))
    #expect(offer.contains("a=rtpmap:125 telephone-event/8000"))
    let restricted = offer.replacingOccurrences(of: "a=fmtp:126 0-11", with: "a=fmtp:126 3-5,10")
        .replacingOccurrences(of: "a=fmtp:125 0-11", with: "a=fmtp:125 9-0")
    let answer = try RTCSDP.answer(to: restricted, ufrag: "answer12", password: String(repeating: "a", count: 24),
                                   fingerprint: fingerprint, audioSSRC: 12, videoSSRC: nil, h264Profile: .baseline)
    #expect(answer.sdp.contains("a=fmtp:126 3,4,5,10"))
    #expect(!answer.sdp.contains("telephone-event/8000"))
    let mapping = try #require(answer.remote.sendTelephoneEvents.first)
    #expect(mapping.accepts(3) && mapping.accepts(10) && !mapping.accepts(0) && !mapping.accepts(11))
    #expect(mapping.accepts(Data([3, 0x8a, 0x03, 0x20])))
    #expect(!mapping.accepts(Data([3, 0xca, 0x03, 0x20])))
    #expect(!mapping.accepts(Data([3, 0x8a, 0, 0])))
    #expect(RTCTelephoneEvents.formats(mappings: [126: "telephone-event/48000"], lines: ["a=fmtp:126 "]).isEmpty)
}

@Test func schedulesTelephoneReportsWithOneMarkerAndThreeEndPackets() throws {
    let format = try #require(RTCTelephoneEvents.offered.last)
    var tone = RTCTelephoneEvents.Tone(event: 11, format: format, timestamp: 1234, now: 100)
    #expect(tone.next(now: 149) == nil)
    var payloads: [Data] = []
    for now: UInt64 in [150, 200, 250, 300, 350] {
        let next = tone.next(now: now)
        let report = try #require(next)
        #expect(report.marker == (now == 150))
        payloads.append(report.payload)
        #expect(tone.timestamp == 1234)
    }
    #expect(tone.finished && tone.next(now: 400) == nil)
    #expect(payloads == [Data([11, 0x0a, 0x01, 0x90]), Data([11, 0x0a, 0x03, 0x20])]
        + Array(repeating: Data([11, 0x8a, 0x04, 0xb0]), count: 3))
    #expect(RTCTelephoneEvents.code("A") == nil && RTCTelephoneEvents.code("#") == 11)
}

@Test func telephonePacketsDoNotCreateArtificialOpusLoss() {
    let receiver = RTCAudioReceiver()
    let opus = Data([0xf8, 0xff, 0xfe])
    receiver.push(.init(payload: opus, timestamp: 0, sequence: 10, ssrc: 12, payloadType: 111), now: 0)
    _ = receiver.takeReady(now: 25)
    let tone = RTCSRTP.Audio(payload: Data([5, 0x8a, 0x04, 0xb0]), timestamp: 960, sequence: 11,
                             ssrc: 12, payloadType: 125)
    receiver.noteTelephoneEvent(tone, now: 25)
    #expect(!receiver.acceptsREDRecovery(sequence: 11, source: 12))
    receiver.push(.init(payload: opus, timestamp: 960, sequence: 12, ssrc: 12, payloadType: 111), now: 40)
    #expect(receiver.takeReady(now: 100).map(\.missingPackets) == [0])
    #expect(receiver.receivedPackets == 3 && receiver.expectedPackets == 3)
}
