import Foundation
import Testing
@testable import SwiftRTC

/// A refused frame is dropped whole, so the caller can drop it and go on.
@Test func refusedVideoFrameConsumesNoSequenceNumbers() throws {
    let identity = try RTCIdentity()
    let engine = try RTCEngine(videoEnabled: true, dataChannelEnabled: false)
    let offer = try engine.makeOffer()
    let candidate = "a=candidate:1 1 UDP 1234 127.0.0.1 34567 typ host\r\n"
    let local = try RTCSDP(answer: offer.replacingOccurrences(of: "a=setup:actpass", with: "a=setup:passive") + candidate, dataChannelOffered: false)
    let server = try RTCDTLS(identity: identity, peerFingerprint: local.fingerprint, role: .server)
    let password = String(repeating: "s", count: 24)
    let answer = try RTCSDP.offer(ufrag: "dropPeer", password: password, fingerprint: identity.fingerprint,
                                  ssrc: 201, videoSSRC: 202, dataChannelEnabled: false)
        .replacingOccurrences(of: "a=setup:actpass", with: "a=setup:passive") + candidate
    _ = try engine.applyAnswer(answer)
    let address = Data([127, 0, 0, 1])
    try server.start(now: 0)
    try engine.addRoute(id: 1, remoteAddress: address, port: 34567, now: 0)
    var connected = false
    for now in 1...20 {
        for event in engine.takeEvents() {
            if case .connected = event { connected = true }
            guard case .datagram(_, let packet) = event else { continue }
            if packet[0] < 4 {
                let request = try RTCSTUN(packet)
                try engine.receive(RTCSTUN.bindingResponse(transaction: request.transaction, address: address, port: 34567, password: password),
                                   route: 1, now: UInt64(now))
            } else if (20...63).contains(packet[0]) { try server.receive(packet, now: UInt64(now)) }
        }
        for packet in server.takeOutput() { try engine.receive(packet, route: 1, now: UInt64(now)) }
        if connected && server.connected { break }
    }
    try #require(connected && server.connected)
    let keys = try #require(server.keyingMaterial)
    let count = server.srtpKeyLength
    let rx = try RTCSRTP(masterKey: keys.prefix(count), masterSalt: keys.subdata(in: 2 * count..<(2 * count + 12)))
    func sequences() throws -> [UInt64] {
        try engine.takeEvents().compactMap { event -> Data? in
            if case .datagram(_, let bytes) = event, bytes.count > 1, bytes[0] & 0xc0 == 0x80, !(192...223).contains(bytes[1]) { return bytes }
            return nil
        }.compactMap { try rx.unprotectAudio($0) }.filter { $0.ssrc != 201 }.map(\.sequence)
    }
    _ = try sequences()
    let large = try H264AccessUnit(nalUnits: [Data([0x65]) + Data(repeating: 0x42, count: H264AccessUnit.maximumBytes - 2_000)], timestamp: 0)
    try engine.sendH264(large, now: 30)
    // Undrained, the next large frame does not fit; it is refused whole.
    #expect(throws: SwiftRTCError("Video output queue exhausted; drain events before submitting another frame.")) {
        try engine.sendH264(try H264AccessUnit(nalUnits: large.nalUnits, timestamp: 3_000), now: 31)
    }
    let sent = try sequences()
    #expect(sent.count > 1700)
    try engine.sendH264(try H264AccessUnit(nalUnits: [Data([0x41, 0x11])], timestamp: 6_000), now: 32)
    #expect(try sequences() == [sent.last! + 1])
}
