import Foundation
import Testing
@testable import SwiftRTC

@Test func screenAndCameraUseIndependentAuthenticatedRTPAndFeedback() throws {
    let identity = try RTCIdentity()
    let engine = try SwiftRTCEngine(videoEnabled: true, dataChannelEnabled: false,
                                    receiveOnlySharingVideo: true, reserveSharingSender: true)
    let offer = try engine.makeOffer()
    let sections = offer.components(separatedBy: "m=video ")
    func ssrc(_ section: String) throws -> UInt32 {
        let line = try #require(section.split(whereSeparator: \.isNewline).first { $0.hasPrefix("a=ssrc:") })
        return try #require(String(line.dropFirst(7)).split(separator: " ").first.flatMap { UInt32($0) })
    }
    let camera = try ssrc(sections[1]), screen = try ssrc(sections[2])
    #expect(camera != screen)
    let candidate = "a=candidate:1 1 UDP 1234 127.0.0.1 34567 typ host\r\n"
    let local = try RTCSDP(answer: offer.replacingOccurrences(of: "a=setup:actpass", with: "a=setup:passive") + candidate, dataChannelOffered: false)
    let server = try RTCDTLS(identity: identity, peerFingerprint: local.fingerprint, role: .server)
    let password = String(repeating: "s", count: 24)
    let answer = try RTCSDP.offer(ufrag: "screenPeer", password: password, fingerprint: identity.fingerprint,
                                  ssrc: 201, videoSSRC: 202, dataChannelEnabled: false,
                                  receiveOnlySharingVideo: true, sharingSenderSSRC: 203)
        .replacingOccurrences(of: "a=setup:actpass", with: "a=setup:passive") + candidate
    _ = try engine.applyAnswer(answer)
    #expect(engine.screenShareSendProfile != nil)

    let rejected = try SwiftRTCEngine(videoEnabled: true, dataChannelEnabled: false,
                                      receiveOnlySharingVideo: true, reserveSharingSender: true)
    let remoteReceive = answer.components(separatedBy: "m=video ")
    _ = try rejected.applyAnswer((remoteReceive.dropLast() + [remoteReceive[2].replacingOccurrences(of: "a=sendrecv", with: "a=sendonly")]).joined(separator: "m=video "))
    #expect(rejected.screenShareSendProfile == nil)
    let testFrame = try H264AccessUnit(nalUnits: [Data([0x65, 0x11])], timestamp: 9_000)
    #expect(throws: SwiftRTCError.self) { try rejected.sendScreenShare(testFrame, now: 0) }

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
                let response = try RTCSTUN.bindingResponse(transaction: request.transaction, address: address, port: 34567, password: password)
                try engine.receive(response, route: 1, now: UInt64(now))
            } else if (20...63).contains(packet[0]) { try server.receive(packet, now: UInt64(now)) }
        }
        for packet in server.takeOutput() { try engine.receive(packet, route: 1, now: UInt64(now)) }
        if connected && server.connected { break }
    }
    #expect(connected && server.connected)
    let keys = try #require(server.keyingMaterial)
    let count = server.srtpKeyLength
    let rx = try RTCSRTP(masterKey: keys.prefix(count), masterSalt: keys.subdata(in: 2 * count..<(2 * count + 12)))
    let tx = try RTCSRTP(masterKey: keys.subdata(in: count..<(2 * count)), masterSalt: keys.suffix(12))
    try engine.sendH264(testFrame, now: 30)
    try engine.sendScreenShare(testFrame, now: 31)
    try engine.sendH264(testFrame, now: 32)
    let encrypted = engine.takeEvents().compactMap { event -> Data? in
        if case .datagram(_, let bytes) = event { return bytes }
        return nil
    }
    let packets = try encrypted.compactMap { try rx.unprotectAudio($0) }
    #expect(packets.map(\.ssrc) == [camera, screen, camera])
    #expect(packets.count == 3 && packets[2].sequence == packets[0].sequence + 1)
    #expect(packets.allSatisfy { $0.payload == Data([0x65, 0x11]) })
    var pli = Data([0x81, 206]); pli.rtc16(2); pli.rtc32(201); pli.rtc32(screen)
    try engine.receive(tx.protectControl(pli), route: 1, now: 35)
    let feedback = engine.takeEvents()
    #expect(feedback.contains { if case .screenShareKeyFrameRequested = $0 { return true }; return false })
    #expect(!feedback.contains { if case .keyFrameRequested = $0 { return true }; return false })
}
