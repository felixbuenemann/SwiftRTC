import CryptoKit
import Foundation
import Testing
@testable import SwiftRTC

private func message(_ type: UInt8, sequence: UInt16, _ body: Data) -> Data {
    var handshake = Data([type]); handshake.rtc24(body.count); handshake.rtc16(sequence); handshake.rtc24(0); handshake.rtc24(body.count)
    return handshake + body
}
private func record(_ handshake: Data, sequence: UInt64) -> Data {
    var record = Data([22,0xfe,0xfd,0,0]); record.rtcInteger(sequence, bytes: 6); record.rtc16(UInt16(handshake.count))
    return record + handshake
}
private func helloExtensions(_ datagram: Data) throws -> [UInt16: Data] {
    var hello = RTCReader(Data(datagram.dropFirst(25)))
    _ = try hello.take(34); _ = try hello.take(Int(hello.u8())); _ = try hello.take(Int(hello.u8()))
    _ = try hello.take(Int(hello.u16())); _ = try hello.take(Int(hello.u8()))
    var extensions = RTCReader(try hello.take(Int(hello.u16()))), result: [UInt16: Data] = [:]
    while extensions.remaining > 0 { let id = try extensions.u16(); result[id] = try extensions.take(Int(extensions.u16())) }
    return result
}

/// A minimal DTLS 1.2 server flight (no cookie, no client certificate request)
/// that selects `curve` for ECDHE and signs it with a P-256 certificate key.
private struct ServerFlight {
    let datagrams: [Data], handshakes: [Data], random = Data(repeating: 7, count: 32)
    init(server: RTCIdentity, clientRandom: Data, curve: UInt16, point: Data) throws {
        var hello = Data([0xfe,0xfd]); hello.append(random); hello.append(contentsOf: [0,0xc0,0x2b,0])
        let extensions = Data([0,14,0,5,0,2,0,7,0, 0,23,0,0])
        hello.rtc16(UInt16(extensions.count)); hello.append(extensions)
        var certificate = Data(); certificate.rtc24(server.certificate.count + 3); certificate.rtc24(server.certificate.count); certificate.append(server.certificate)
        var parameters = Data([3]); parameters.rtc16(curve); parameters.append(UInt8(point.count)); parameters.append(point)
        let signature = try server.key.signature(for: clientRandom + random + parameters).derRepresentation
        var exchange = parameters; exchange.append(contentsOf: [4,3]); exchange.rtc16(UInt16(signature.count)); exchange.append(signature)
        handshakes = [message(2, sequence: 0, hello), message(11, sequence: 1, certificate), message(12, sequence: 2, exchange), message(14, sequence: 3, Data())]
        datagrams = handshakes.enumerated().map { record($0.element, sequence: UInt64($0.offset)) }
    }
}

@Test func dtlsHelloOffersBothCurvesTeamsMediaNeeds() throws {
    let client = try RTCDTLS(identity: try RTCIdentity(), peerFingerprint: Data(repeating: 1, count: 32))
    try client.start(now: 0)
    let extensions = try helloExtensions(#require(client.takeOutput().first))
    // P-256 first, then P-384: a peer whose certificate key is P-384 cannot answer without it.
    #expect(extensions[10] == Data([0,4,0,23,0,24]))
    #expect(extensions[13] == Data([0,8,4,3,5,3,4,1,8,4]))
    #expect(extensions[14] == Data([0,4,0,8,0,7,0]))
}

@Test(arguments: [UInt16(23), 24]) func dtlsCompletesKeyAgreementOnTheCurveThePeerSelects(curve: UInt16) throws {
    let server = try RTCIdentity()
    let client = try RTCDTLS(identity: try RTCIdentity(), peerFingerprint: RTCCrypto.sha256(server.certificate))
    try client.start(now: 0)
    let hello = try #require(client.takeOutput().first)
    let clientRandom = Data(hello.dropFirst(27).prefix(32))
    let p256 = P256.KeyAgreement.PrivateKey(), p384 = P384.KeyAgreement.PrivateKey()
    let flight = try ServerFlight(server: server, clientRandom: clientRandom, curve: curve,
                                  point: curve == 23 ? p256.publicKey.x963Representation : p384.publicKey.x963Representation)
    for datagram in flight.datagrams { try client.receive(datagram, now: 1) }
    let output = client.takeOutput()
    try #require(output.count == 3)
    let exchange = Data(output[0].dropFirst(13))
    #expect(exchange.first == 16 && output[1].first == 20 && output[2].first == 22)
    let point = Data(exchange.dropFirst(13))
    #expect(Int(exchange[exchange.startIndex + 12]) == point.count && point.count == (curve == 23 ? 65 : 97))
    // Derive the keys independently and open the client's encrypted Finished: this
    // only succeeds when both sides agreed on the same ECDH secret for that curve.
    let secret = curve == 23
        ? try p256.sharedSecretFromKeyAgreement(with: P256.KeyAgreement.PublicKey(x963Representation: point)).withUnsafeBytes { Data($0) }
        : try p384.sharedSecretFromKeyAgreement(with: P384.KeyAgreement.PublicKey(x963Representation: point)).withUnsafeBytes { Data($0) }
    let transcript = Data(hello.dropFirst(13)) + flight.handshakes.reduce(Data(), +) + exchange
    let master = RTCCrypto.prf(secret: secret, label: "extended master secret", seed: RTCCrypto.sha256(transcript), count: 48)
    let keys = RTCCrypto.prf(secret: master, label: "key expansion", seed: flight.random + clientRandom, count: 40)
    let body = Data(output[2].dropFirst(13)), explicit = Data(body.prefix(8))
    var aad = explicit; aad.append(22); aad.rtc16(0xfefd); aad.rtc16(UInt16(body.count - 24))
    let finished = try RTCCrypto.open(Data(body.dropFirst(8)), key: SymmetricKey(data: keys.subdata(in: 0..<16)),
                                      nonce: keys.subdata(in: 32..<36) + explicit, aad: aad)
    let verify = RTCCrypto.prf(secret: master, label: "client finished", seed: RTCCrypto.sha256(transcript), count: 12)
    #expect(finished.first == 20 && Data(finished.suffix(12)) == verify)
    #expect(client.negotiationSummary == "version=fefd,suite=c02b,ext14=7,ext23,certificate=ec256,curve=\(curve),signature=403")
}

@Test func dtlsRejectsCurvesItDidNotOffer() throws {
    let server = try RTCIdentity()
    func attempt(curve: UInt16, point: Data) throws {
        let client = try RTCDTLS(identity: try RTCIdentity(), peerFingerprint: RTCCrypto.sha256(server.certificate))
        try client.start(now: 0)
        let hello = try #require(client.takeOutput().first)
        let flight = try ServerFlight(server: server, clientRandom: Data(hello.dropFirst(27).prefix(32)), curve: curve, point: point)
        for datagram in flight.datagrams { try client.receive(datagram, now: 1) }
    }
    #expect(throws: SwiftRTCError.self) { try attempt(curve: 29, point: Data(repeating: 9, count: 32)) }
    #expect(throws: SwiftRTCError.self) { try attempt(curve: 25, point: Data(repeating: 4, count: 133)) }
    // A point of the other curve's size is not accepted under the announced curve.
    #expect(throws: SwiftRTCError.self) { try attempt(curve: 24, point: P256.KeyAgreement.PrivateKey().publicKey.x963Representation) }
    #expect(throws: SwiftRTCError.self) { try attempt(curve: 23, point: P384.KeyAgreement.PrivateKey().publicKey.x963Representation) }
}
