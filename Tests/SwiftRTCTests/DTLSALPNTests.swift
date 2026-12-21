import Foundation
import Testing
@testable import SwiftRTC

private func clientHelloExtensions(_ datagram: Data) throws -> [UInt16: Data] {
    var record = RTCReader(datagram)
    #expect(try record.u8() == 22)
    _ = try record.take(10)
    let length = Int(try record.u16())
    var handshake = RTCReader(try record.take(length))
    #expect(try handshake.u8() == 1)
    let helloLength = try handshake.u24()
    _ = try handshake.take(8)
    var hello = RTCReader(try handshake.take(helloLength))
    _ = try hello.take(34)
    _ = try hello.take(Int(hello.u8()))
    _ = try hello.take(Int(hello.u8()))
    _ = try hello.take(Int(hello.u16()))
    _ = try hello.take(Int(hello.u8()))
    var extensions = RTCReader(try hello.take(Int(hello.u16())))
    var result: [UInt16: Data] = [:]
    while extensions.remaining > 0 {
        let id = try extensions.u16()
        result[id] = try extensions.take(Int(extensions.u16()))
    }
    return result
}
private func serverHello(alpn: Data?) -> Data {
    func ext(_ id: UInt16, _ data: Data) -> Data {
        var value = Data(); value.rtc16(id); value.rtc16(UInt16(data.count)); value.append(data); return value
    }
    var extensions = ext(14, Data([0,2,0,7,0])) + ext(23, Data())
    if let alpn { extensions.append(ext(16, alpn)) }
    var body = Data([0xfe,0xfd]); body.append(Data(repeating: 1, count: 32))
    body.append(contentsOf: [0,0xc0,0x2b,0]); body.rtc16(UInt16(extensions.count)); body.append(extensions)
    var handshake = Data([2]); handshake.rtc24(body.count); handshake.rtc16(0); handshake.rtc24(0); handshake.rtc24(body.count); handshake.append(body)
    var record = Data([22,0xfe,0xfd,0,0]); record.rtcInteger(0, bytes: 6); record.rtc16(UInt16(handshake.count)); record.append(handshake)
    return record
}
private func helloVerifyRequest() -> Data {
    let body = Data([0xfe,0xfd,2,0xaa,0xbb])
    var handshake = Data([3]); handshake.rtc24(body.count); handshake.rtc16(0); handshake.rtc24(0); handshake.rtc24(body.count); handshake.append(body)
    var record = Data([22,0xfe,0xfd,0,0]); record.rtcInteger(0, bytes: 6); record.rtc16(UInt16(handshake.count)); record.append(handshake)
    return record
}
@Test func dtlsALPNIsOptionalOnlyByExplicitConfiguration() throws {
    let identity = try RTCIdentity(), fingerprint = Data(repeating: 1, count: 32)
    let normal = try RTCDTLS(identity: identity, peerFingerprint: fingerprint)
    let omitted = try RTCDTLS(identity: identity, peerFingerprint: fingerprint, omitALPN: true)
    try normal.start(now: 0); try omitted.start(now: 0)
    let standard = try clientHelloExtensions(#require(normal.takeOutput().first))
    let without = try clientHelloExtensions(#require(omitted.takeOutput().first))
    #expect(standard[16] == Data([0,7,6]) + Data("webrtc".utf8))
    #expect(without[16] == nil)
    for id: UInt16 in [10,11,13,14,23] { #expect(standard[id] == without[id]) }
    #expect(standard.count == without.count + 1)
    try normal.receive(serverHello(alpn: Data([0,7,6]) + Data("webrtc".utf8)), now: 1)
    #expect(normal.hasServerHello)
    #expect(throws: SwiftRTCError.self) { try omitted.receive(serverHello(alpn: Data([0,7,6]) + Data("webrtc".utf8)), now: 1) }
    #expect(!omitted.hasServerHello)
    let noALPN = try RTCDTLS(identity: identity, peerFingerprint: fingerprint, omitALPN: true)
    try noALPN.start(now: 0)
    try noALPN.receive(serverHello(alpn: nil), now: 1)
    #expect(noALPN.hasServerHello)
    let retried = try RTCDTLS(identity: identity, peerFingerprint: fingerprint, omitALPN: true)
    try retried.start(now: 0); _ = retried.takeOutput()
    try retried.receive(helloVerifyRequest(), now: 1)
    let secondHello = try clientHelloExtensions(#require(retried.takeOutput().first))
    #expect(secondHello[16] == nil && secondHello[14] == standard[14])
}
