import Foundation
import Testing
@testable import SwiftRTC

private func senderInfoFields(_ data: Data) throws -> [UInt32] {
    var reader = RTCReader(data)
    return try (0..<5).map { _ in try reader.u32() }
}
@Test func senderReportClockProjectsAcrossPausesDTXAndRollover() throws {
    var audio = RTCPSenderClock(), video = RTCPSenderClock()
    #expect(audio.senderInfo(now: 0, ticksPerMillisecond: 48, ntpSeconds: 1, ntpFraction: 2, packetCount: 0, octetCount: 0) == nil)
    audio.observe(timestamp: UInt32.max - 47, now: 1000)
    video.observe(timestamp: 123_000, now: 1010)
    let audioInfo = try #require(audio.senderInfo(now: 1020, ticksPerMillisecond: 48, ntpSeconds: 42, ntpFraction: 99, packetCount: 7, octetCount: 700))
    let videoInfo = try #require(video.senderInfo(now: 1020, ticksPerMillisecond: 90, ntpSeconds: 42, ntpFraction: 99, packetCount: 9, octetCount: 900))
    #expect(try senderInfoFields(audioInfo) == [42,99,912,7,700])
    #expect(try senderInfoFields(videoInfo) == [42,99,123_900,9,900])
    // DTX/pause: clocks advance even when no additional RTP packet is sent.
    let paused = try #require(audio.senderInfo(now: 6000, ticksPerMillisecond: 48, ntpSeconds: 47, ntpFraction: 0, packetCount: 7, octetCount: 700))
    #expect(try senderInfoFields(paused)[2] == (UInt32.max - 47) &+ 240_000)
    // Even extremely long elapsed durations wrap cleanly, without integer traps.
    let longPause = try #require(video.senderInfo(now: UInt64.max, ticksPerMillisecond: 90, ntpSeconds: 1, ntpFraction: 2, packetCount: 9, octetCount: 900))
    let expected = UInt32(123_000) &+ (UInt32(truncatingIfNeeded: UInt64.max - 1010) &* 90)
    #expect(try senderInfoFields(longPause)[2] == expected)
    let earlier = try #require(video.senderInfo(now: 1000, ticksPerMillisecond: 90, ntpSeconds: 1, ntpFraction: 2, packetCount: 9, octetCount: 900))
    #expect(try senderInfoFields(earlier)[2] == 123_000)
    video.observe(timestamp: 42, now: 7000)
    let newOrigin = try #require(video.senderInfo(now: 7010, ticksPerMillisecond: 90, ntpSeconds: 50, ntpFraction: 0, packetCount: 10, octetCount: 1000))
    #expect(try senderInfoFields(newOrigin)[2] == 942)
}
