import Foundation
import Testing
import Security
@testable import SwiftRTC

private func hex(_ value: String) -> Data {
    let value = value.filter { !$0.isWhitespace }
    return Data(stride(from: 0, to: value.count, by: 2).map { index in
        let start = value.index(value.startIndex, offsetBy: index)
        return UInt8(value[start..<value.index(start, offsetBy: 2)], radix: 16)!
    })
}

@Test func rtcReaderReadsNetworkOrderAndKeepsItsOffsetAfterOutOfBoundsReads() throws {
    let slice = Data(0..<19).dropFirst()
    var reader = RTCReader(slice)
    #expect(try reader.u8() == 0x01)
    #expect(try reader.u16() == 0x0203)
    #expect(try reader.u24() == 0x040506)
    #expect(try reader.u32() == 0x0708090a)
    #expect(throws: SwiftRTCError.self) { try reader.integer(9) }
    #expect(reader.offset == 10)
    #expect(try reader.integer(8) == 0x0b0c0d0e0f101112)
    #expect(try reader.take(0).isEmpty)
    #expect(throws: SwiftRTCError.self) { try reader.take(-1) }
    #expect(throws: SwiftRTCError.self) { try reader.u8() }
    #expect(reader.offset == 18 && reader.remaining == 0)
}

@Test func stunAcceptsRFC5769RequestAndRejectsWrongPasswordAndTampering() throws {
    // RFC 5769 section 2.1, including nonzero attribute padding.
    let vector = hex("""
    000100582112a442b7e7a701bc34d686fa87dfae
    802200105354554e207465737420636c69656e74
    002400046e0001ff80290008932ff9b151263b36
    000600096576746a3a68367659202020
    000800149aeaa70cbfd8cb56781ef2b5b2d3f249c1b571a2
    80280004e57a3bcf
    """)
    let request = try RTCSTUN(vector)
    #expect(request.authenticated(password: "VOkJxbRl1RmTxUk/WvJxBt"))
    #expect(!request.authenticated(password: "incorrect"))
    #expect(String(data: request.value(0x0006)!, encoding: .utf8) == "evtj:h6vY")
    var altered = vector; altered[30] ^= 1
    #expect(throws: SwiftRTCError.self) { try RTCSTUN(altered) }
    for length in 0..<vector.count {
        #expect(throws: SwiftRTCError.self) { try RTCSTUN(Data(vector.prefix(length))) }
    }
}

@Test func stunResponseMatchesRFC5769MappedIPv4Address() throws {
    let transaction = hex("b7e7a701bc34d686fa87dfae")
    let response = try RTCSTUN.bindingResponse(transaction: transaction, address: Data([192,0,2,1]),
        port: 32853, password: "test-password")
    let parsed = try RTCSTUN(response)
    #expect(parsed.type == 0x0101 && parsed.transaction == transaction)
    #expect(parsed.authenticated(password: "test-password"))
    #expect(parsed.value(0x0020) == hex("0001a147e112a643"))
}

@Test func crcMatchesIndependentKnownValues() {
    #expect(RTCCRC.checksum(Data("123456789".utf8)) == 0xcbf43926)
    #expect(RTCCRC.checksum(Data("123456789".utf8), castagnoli: true) == 0xe3069283)
}

@Test func iceValidatesThenNominatesBeforeStartingDTLS() throws {
    let engine = try SwiftRTCEngine()
    let answer = try RTCSDP.offer(ufrag: "remote12", password: String(repeating: "p", count: 24),
        fingerprint: Data(repeating: 0xaa, count: 32), ssrc: 123)
        .replacingOccurrences(of: "a=setup:actpass", with: "a=setup:passive") +
        "a=ice-lite\r\na=candidate:1 1 UDP 1234 127.0.0.1 18766 typ host\r\n"
    _ = try engine.applyAnswer(answer)
    try engine.addRoute(id: 1, remoteAddress: Data([127,0,0,1]), port: 18766, now: 0)
    let first = try #require(engine.takeEvents().compactMap { event -> Data? in
        if case .datagram(_, let data) = event { return data }; return nil
    }.first)
    let check = try RTCSTUN(first)
    #expect(check.value(0x0025) == nil)
    func reply(_ request: RTCSTUN) throws -> Data {
        try RTCSTUN.bindingResponse(transaction: request.transaction, address: Data([127,0,0,1]),
            port: 12345, password: String(repeating: "p", count: 24))
    }
    try engine.receive(reply(check), route: 1, now: 10)
    #expect(engine.selectedRoute == nil)
    #expect(engine.mediaHealth(now: 10).roundTripMilliseconds == nil)
    let nomination = try #require(engine.takeEvents().compactMap { event -> Data? in
        if case .datagram(_, let data) = event { return data }; return nil
    }.first)
    let nominate = try RTCSTUN(nomination)
    #expect(nominate.value(0x0025) != nil && nominate.transaction != check.transaction)
    // A delayed response from the validation transaction cannot authorize DTLS.
    try engine.receive(reply(check), route: 1, now: 15)
    #expect(engine.takeEvents().isEmpty && engine.selectedRoute == nil)
    try engine.receive(reply(nominate), route: 1, now: 20)
    #expect(engine.selectedRoute == 1)
    #expect(engine.mediaHealth(now: 20).roundTripMilliseconds == 10)
    #expect(engine.takeEvents().contains { event in
        if case .datagram(_, let data) = event { return data.first == 22 }; return false
    })
    try engine.checkConsent(now: 25)
    let refreshed = try #require(engine.takeEvents().compactMap { event -> Data? in
        if case .datagram(_, let data) = event { return data }; return nil
    }.first)
    let consent = try RTCSTUN(refreshed)
    #expect(consent.value(0x0025) != nil && consent.transaction != nominate.transaction)
    try engine.receive(reply(consent), route: 1, now: 30)
    #expect(engine.selectedRoute == 1)
    #expect(engine.mediaHealth(now: 30).roundTripMilliseconds == 5)
    #expect(engine.mediaHealth(now: 15_031).roundTripMilliseconds == nil)
    #expect(engine.takeEvents().isEmpty)
}

@Test func swiftSDPRequiresFingerprintAndSupportedPeerRole() throws {
    let offer = try RTCSDP.offer(ufrag: "12345678", password: String(repeating: "a", count: 24),
        fingerprint: Data(repeating: 0xaa, count: 32), ssrc: 123)
    let answer = offer.replacingOccurrences(of: "a=setup:actpass", with: "a=setup:passive") +
        "a=ice-lite\r\na=candidate:1 1 UDP 1234 127.0.0.1 18766 typ host\r\n"
    let parsed = try RTCSDP(answer: answer)
    #expect(parsed.opusPayloadType == 111 && parsed.sctpPort == 5000)
    #expect(parsed.candidates.first?.host == "127.0.0.1")
    #expect(try !RTCSDP(answer: answer.replacingOccurrences(of: "a=ice-lite", with: "")).iceLite)
    #expect(throws: SwiftRTCError.self) { try RTCSDP(answer: answer.replacingOccurrences(of: "setup:passive", with: "setup:active")) }
    #expect(throws: SwiftRTCError.self) { try RTCSDP(answer: answer + "a=ice-pwd:conflicting-password\r\n") }
}

@Test func srtpDerivationMatchesRFC3711() throws {
    let master = hex("E1F97A0D3E018BE0D64FA32C06DE4139")
    let salt = hex("0EC675AD498AFEEBB6960B3AABE6")
    #expect(try RTCSRTP.derive(master, salt: salt, label: 0, count: 16) == hex("C61E7A93744F39EE10734AFE3FF7A087"))
    #expect(try RTCSRTP.derive(master, salt: salt, label: 2, count: 14) == hex("30CBBC08863D8C85D49DB34A9AE1"))
}

@Test func srtpMatchesRFC7714AndRejectsReplaysAndTampering() throws {
    let key = hex("000102030405060708090a0b0c0d0e0f"), salt = hex("517569642070726f2071756f")
    let plaintext = hex("47616c6c696120657374206f6d6e69732064697669736120696e207061727465732074726573")
    let encrypted = hex("8040f17b8041f8d35501a0b2f24de3a3fb34de6cacba861c9d7e4bcabe633bd50d294e6f42a5f47a51c7d19b36de3adf8833899d7f27beb16a9152cf765ee4390cce")
    let sender = try RTCSRTP(sessionKey: key, sessionSalt: salt)
    #expect(try sender.protectAudio(payload: plaintext, payloadType: 64, ssrc: 0x5501a0b2, timestamp: 0x8041f8d3, index: 0xf17b) == encrypted)
    let receiver = try RTCSRTP(sessionKey: key, sessionSalt: salt)
    var tampered = encrypted; tampered[20] ^= 1
    #expect(try receiver.unprotectAudio(tampered) == nil)
    #expect(try receiver.unprotectAudio(encrypted)?.payload == plaintext)
    #expect(try receiver.unprotectAudio(encrypted) == nil)
}

@Test func srtpRolloverAndSrtcpRoundTrip() throws {
    let sender = try RTCSRTP(masterKey: Data(repeating: 1, count: 16), masterSalt: Data(repeating: 2, count: 12))
    let receiver = try RTCSRTP(masterKey: Data(repeating: 1, count: 16), masterSalt: Data(repeating: 2, count: 12))
    for index: UInt64 in [65534,65535,65536,65538,65537] {
        let encrypted = try sender.protectAudio(payload: Data([1,2]), payloadType: 111, ssrc: 33, timestamp: 0, index: index)
        #expect(try receiver.unprotectAudio(encrypted)?.sequence == index)
    }
    let rr = hex("80c9000100000021")
    let encrypted = try sender.protectControl(rr)
    #expect(try receiver.unprotectControl(encrypted) == rr)
    #expect(try receiver.unprotectControl(encrypted) == nil)
}

@Test func transientDTLSCertificateIsReadableByAppleSecurity() throws {
    let identity = try RTCIdentity()
    let certificate = try #require(SecCertificateCreateWithData(nil, identity.certificate as CFData))
    #expect(SecCertificateCopyKey(certificate) != nil)
    #expect(identity.fingerprint.count == 32)
}

@Test func opusPacketInspectorSeparatesFECFromCELTAndRejectsInvalidFraming() {
    #expect(OpusPacketInfo(Data([0x48,0xc0,0x00]))?.hasFEC == true)
    #expect(OpusPacketInfo(Data([0x48,0x80,0x00]))?.hasFEC == false)
    #expect(OpusPacketInfo(Data([0xf8,0xff,0xfe]))?.mode == .celt)
    #expect(OpusPacketInfo(Data([0xf8,0xff,0xfe]))?.hasFEC == false)
    #expect(OpusPacketInfo(Data([0x48,0xc0,0]))?.samples == 960)
    #expect(OpusPacketInfo(Data([0x4b,0])) == nil)
}

@Test(.enabled(if: FileManager.default.fileExists(atPath: "build/fec-probe/fec-fixture.json")))
func opusPacketInspectorAgreesWithHostLibopusFECFixture() throws {
    let data = try Data(contentsOf: URL(fileURLWithPath: "build/fec-probe/fec-fixture.json"))
    let object = try #require(JSONSerialization.jsonObject(with: data) as? [String:Any])
    let encoded = try #require(object["packets"] as? [String])
    let packets = try encoded.map { try #require(Data(base64Encoded: $0)) }
    #expect(packets.filter { OpusPacketInfo($0)?.hasFEC == true }.count == object["fecPacketCount"] as? Int)
}
