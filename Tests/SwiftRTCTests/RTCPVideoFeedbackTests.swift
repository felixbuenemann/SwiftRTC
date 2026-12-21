import Foundation
import Testing
@testable import SwiftRTC

@Test func videoReceiverReportsMatchSSRCAndRequireCompleteBlocks() throws {
    var body = Data(repeating: 0, count: 4)
    body.rtc32(123); body.append(32); body.rtc24(2); body.rtc32(0x0001_2345)
    body.append(Data(repeating: 0, count: 12))
    let report = try #require(RTCPVideoFeedback.parse(type: 201, reportCount: 1, body: body, videoSSRC: 123))
    #expect(report.fractionLost == 32 && report.extendedHighestSequence == 0x0001_2345)
    #expect(RTCPVideoFeedback.parse(type: 201, reportCount: 1, body: body, videoSSRC: 456) == nil)
    #expect(RTCPVideoFeedback.parse(type: 201, reportCount: 2, body: body, videoSSRC: 123) == nil)
    #expect(RTCPVideoFeedback.parse(type: 201, reportCount: 1, body: Data(body.dropLast()), videoSSRC: 123) == nil)
    #expect(RTCPVideoFeedback.parse(type: 206, reportCount: 1, body: body, videoSSRC: 123) == nil)
    var sender = Data(repeating: 0, count: 24); sender.append(body.dropFirst(4))
    #expect(RTCPVideoFeedback.parse(type: 200, reportCount: 1, body: sender, videoSSRC: 123) == report)
}

@Test func tamperedVideoReceiverReportCannotAuthenticate() throws {
    let sender = try RTCSRTP(masterKey: Data(repeating: 7, count: 32), masterSalt: Data(repeating: 8, count: 12))
    let receiver = try RTCSRTP(masterKey: Data(repeating: 7, count: 32), masterSalt: Data(repeating: 8, count: 12))
    var rr = Data([0x81,201]); rr.rtc16(7); rr.rtc32(456)
    rr.rtc32(123); rr.append(32); rr.rtc24(2); rr.rtc32(0x0001_2345); rr.append(Data(repeating: 0, count: 12))
    let protected = try sender.protectControl(rr)
    var tampered = protected; tampered[10] ^= 1
    #expect(try receiver.unprotectControl(tampered) == nil)
    let authenticated = try #require(try receiver.unprotectControl(protected))
    let report = try #require(RTCPVideoFeedback.parse(type: 201, reportCount: 1, body: Data(authenticated.dropFirst(4)), videoSSRC: 123))
    #expect(report.fractionLost == 32 && report.extendedHighestSequence == 0x0001_2345)
}
