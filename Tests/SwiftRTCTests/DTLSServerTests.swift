import Foundation
import Testing
@testable import SwiftRTC

@Test func dtlsServerAndClientAuthenticateAndExchangeData() throws {
    let clientIdentity = try RTCIdentity(), serverIdentity = try RTCIdentity()
    let client = try RTCDTLS(identity: clientIdentity, peerFingerprint: RTCCrypto.sha256(serverIdentity.certificate))
    let server = try RTCDTLS(identity: serverIdentity, peerFingerprint: RTCCrypto.sha256(clientIdentity.certificate), role: .server)
    try server.start(now: 0); try client.start(now: 0)
    for instant in 0..<10 {
        for packet in client.takeOutput() { try server.receive(packet, now: UInt64(instant)) }
        for packet in server.takeOutput() { try client.receive(packet, now: UInt64(instant)) }
        if client.connected && server.connected { break }
    }
    #expect(client.connected && server.connected)
    #expect(client.srtpKeyLength == server.srtpKeyLength && client.keyingMaterial == server.keyingMaterial)
    try client.sendApplication(Data([1,2,3]))
    let packets = client.takeOutput()
    for packet in packets { try server.receive(packet, now: 20); try server.receive(packet, now: 21) }
    try server.sendApplication(Data([4,5])); for packet in server.takeOutput() { try client.receive(packet, now: 20) }
    #expect(server.takeApplicationData() == [Data([1,2,3])])
    #expect(client.takeApplicationData() == [Data([4,5])])
}

private func dtlsPair(serverPeerFingerprint: Data? = nil) throws -> (RTCDTLS, RTCDTLS) {
    let clientIdentity = try RTCIdentity(), serverIdentity = try RTCIdentity()
    let client = try RTCDTLS(identity: clientIdentity, peerFingerprint: RTCCrypto.sha256(serverIdentity.certificate))
    let server = try RTCDTLS(identity: serverIdentity, peerFingerprint: serverPeerFingerprint ?? RTCCrypto.sha256(clientIdentity.certificate), role: .server)
    try server.start(now: 0); try client.start(now: 0)
    for packet in client.takeOutput() { try server.receive(packet, now: 0) }
    for packet in server.takeOutput() { try client.receive(packet, now: 1) }
    return (client, server)
}

@Test func dtlsServerRejectsWrongClientFingerprintAndSignature() throws {
    let (wrongClient, wrongServer) = try dtlsPair(serverPeerFingerprint: Data(repeating: 0, count: 32))
    let wrongFlight = wrongClient.takeOutput()
    #expect(throws: SwiftRTCError.self) { for packet in wrongFlight { try wrongServer.receive(packet, now: 2) } }
    #expect(!wrongServer.connected && wrongServer.keyingMaterial == nil)
    let (client, server) = try dtlsPair()
    var flight = client.takeOutput()
    let index = try #require(flight.firstIndex { $0.count > 13 && $0[0] == 22 && $0[13] == 15 })
    flight[index][flight[index].count - 1] ^= 1
    #expect(throws: SwiftRTCError.self) { for packet in flight { try server.receive(packet, now: 2) } }
    #expect(!server.connected && server.keyingMaterial == nil)
}

@Test func dtlsServerRecoversCorruptedAndLostFinishedFlights() throws {
    let (client, server) = try dtlsPair()
    var flight = client.takeOutput()
    let finished = try #require(flight.firstIndex { $0.count > 13 && $0[0] == 22 && $0[3] == 0 && $0[4] == 1 })
    flight[finished][flight[finished].count - 1] ^= 1
    for packet in flight { try server.receive(packet, now: 2) }
    #expect(!server.connected && server.keyingMaterial == nil)
    try client.tick(now: 1_001)
    for packet in client.takeOutput() { try server.receive(packet, now: 1_001) }
    #expect(server.connected && !client.connected)
    _ = server.takeOutput() // Drop the final server flight.
    try client.tick(now: 3_001)
    for packet in client.takeOutput() { try server.receive(packet, now: 3_001) }
    let repeated = server.takeOutput()
    #expect(!repeated.isEmpty)
    for packet in repeated { try client.receive(packet, now: 3_001) }
    #expect(client.connected && server.connected && client.keyingMaterial == server.keyingMaterial)
}

@Test func dtlsServerTimesOutWithoutClientHello() throws {
    let server = try RTCDTLS(identity: RTCIdentity(), peerFingerprint: Data(repeating: 1, count: 32), role: .server)
    try server.start(now: 0)
    #expect(server.hasStarted && server.takeOutput().isEmpty && server.nextDeadline == 1_000)
    for time: UInt64 in [1_000, 3_000, 7_000, 11_000, 15_000, 19_000] { try server.tick(now: time) }
    #expect(throws: SwiftRTCError.self) { try server.tick(now: 23_000) }
}

@Test func activeDTLSAnswerRequiresRTPOnlyAndRejectsAmbiguousRoles() throws {
    let fingerprint = Data(repeating: 0xaa, count: 32)
    let audio = try RTCSDP.offer(ufrag: "remote12", password: String(repeating: "p", count: 24), fingerprint: fingerprint,
                                 ssrc: 123, videoSSRC: 456, dataChannelEnabled: false)
    let active = audio.replacingOccurrences(of: "a=setup:actpass", with: "a=setup:active") + "a=candidate:1 1 UDP 1234 127.0.0.1 12345 typ host\r\n"
    #expect(try RTCSDP(answer: active, dataChannelOffered: false).setup == "active")
    let engine = try SwiftRTCEngine(videoEnabled: true, dataChannelEnabled: false)
    _ = try engine.applyAnswer(active)
    for role in ["actpass", "holdconn", "unknown"] {
        let bad = audio.replacingOccurrences(of: "a=setup:actpass", with: "a=setup:\(role)")
        #expect(throws: SwiftRTCError.self) { try RTCSDP(answer: bad, dataChannelOffered: false) }
    }
    let application = try RTCSDP.offer(ufrag: "remote12", password: String(repeating: "p", count: 24), fingerprint: fingerprint,
                                       ssrc: 123, videoSSRC: 456, dataChannelEnabled: true)
        .replacingOccurrences(of: "a=setup:actpass", with: "a=setup:active")
    #expect(throws: SwiftRTCError.self) { try RTCSDP(answer: application) }
    #expect(throws: SwiftRTCError.self) { try SwiftRTCEngine(videoEnabled: true, dataChannelEnabled: true).applyAnswer(application) }
}
