import Foundation
import Testing
@testable import SwiftRTC

/// Starts where a 24,578-packet stream reaches its first 16-bit rollover.
/// Everything stays in memory; no socket, codec service, or media device is used.
@Test func sustainedAESGCMVideoCrossesTwoSequenceRolloversFromRandomOrigin() throws {
    for keyBytes in [16, 32] {
        let key = Data((0..<keyBytes).map(UInt8.init)), salt = Data(repeating: 9, count: 12)
        let sender = try RTCSRTP(masterKey: key, masterSalt: salt), receiver = try RTCSRTP(masterKey: key, masterSalt: salt)
        let reassembly = RTCH264Receiver(ssrc: 9, nack: true, pli: true)
        let start: UInt64 = 65536 - 24578
        let count = 100_200
        var completed = 0
        for offset in 0..<count {
            let sequence = start + UInt64(offset), now = UInt64(offset) * 33
            let timestamp = UInt32(truncatingIfNeeded: UInt64(UInt32.max - 90_000) + UInt64(offset) * 3000)
            let payload = Data([offset == 0 ? 0x65 : 0x41, UInt8(truncatingIfNeeded: offset), UInt8(truncatingIfNeeded: offset >> 8)])
            let encrypted = try sender.protectAudio(payload: payload, payloadType: 107, ssrc: 9, timestamp: timestamp,
                index: sequence, marker: true, extensions: RTCSRTP.HeaderExtensions([1: Data("video".utf8)]))
            guard let plain = try receiver.unprotectAudio(encrypted), plain.sequence == sequence, plain.payload == payload else {
                Issue.record("AES-GCM receive diverged at relative packet \(offset), key bits \(keyBytes * 8)"); return
            }
            reassembly.push(plain, now: now)
            let ready = reassembly.takeReady(now: now + 20)
            guard ready.count == 1, ready[0].timestamp == timestamp, ready[0].nalUnits == [payload] else {
                Issue.record("H.264 receive diverged at relative frame \(offset), key bits \(keyBytes * 8)"); return
            }
            completed += ready.count
        }
        #expect(completed == count && reassembly.droppedFrames == 0 && reassembly.bufferedPackets == 0)
    }
}

@Test func previousROCRepairsAndForgedWrapPacketsDoNotPoisonAuthentication() throws {
    let key = Data(0..<32), salt = Data(repeating: 2, count: 12)
    let sender = try RTCSRTP(masterKey: key, masterSalt: salt), receiver = try RTCSRTP(masterKey: key, masterSalt: salt)
    func encrypted(_ index: UInt64) throws -> Data {
        try sender.protectAudio(payload: Data([0x65, 1]), payloadType: 107, ssrc: 9, timestamp: 0, index: index, marker: true)
    }
    #expect(try receiver.unprotectAudio(encrypted(65532))?.sequence == 65532)
    var forged = try encrypted(65536); forged[forged.count - 1] ^= 1
    #expect(try receiver.unprotectAudio(forged) == nil)
    #expect(try receiver.unprotectAudio(encrypted(65534))?.sequence == 65534)
    #expect(try receiver.unprotectAudio(encrypted(65536))?.sequence == 65536)
    // A late, previously missing packet from the old ROC must use that old nonce.
    #expect(try receiver.unprotectAudio(encrypted(65533))?.sequence == 65533)
    #expect(try receiver.unprotectAudio(encrypted(65535))?.sequence == 65535)
    #expect(try receiver.unprotectAudio(encrypted(65535)) == nil)
    #expect(try receiver.unprotectAudio(encrypted(65537))?.sequence == 65537)
}

@Test func fragmentedIDRAcrossWrapReordersAndRecoversMissingMiddlePacket() throws {
    let key = Data(0..<32), salt = Data(repeating: 7, count: 12)
    let sender = try RTCSRTP(masterKey: key, masterSalt: salt), receiver = try RTCSRTP(masterKey: key, masterSalt: salt)
    let reassembly = RTCH264Receiver(ssrc: 9, nack: true, pli: true)
    let unit = try H264AccessUnit(nalUnits: [Data([0x65]) + Data(repeating: 0x55, count: 3900)], timestamp: UInt32.max - 1000)
    let payloads = try H264Packetizer.packetize(unit, maximumPayloadBytes: 1000)
    var encrypted: [Data] = []
    for (offset, payload) in payloads.enumerated() {
        encrypted.append(try sender.protectAudio(payload: payload.data, payloadType: 107, ssrc: 9,
            timestamp: unit.timestamp, index: 65534 + UInt64(offset), marker: payload.marker))
    }
    for (position, offset) in [0, 2, 3].enumerated() {
        reassembly.push(try #require(try receiver.unprotectAudio(encrypted[offset])), now: UInt64(position))
    }
    #expect(reassembly.takeReady(now: 20).isEmpty)
    #expect(reassembly.takeNacks(now: 11) == [65535])
    reassembly.push(try #require(try receiver.unprotectAudio(encrypted[1])), now: 15)
    #expect(reassembly.takeReady(now: 21) == [unit])
    #expect(reassembly.droppedFrames == 0 && !reassembly.takePLI(now: 21))
}

@Test func markerLossAcrossWrapDoesNotStallLaterKeyFrameRecovery() throws {
    let receiver = RTCH264Receiver(ssrc: 9, nack: true, pli: true)
    func packet(_ index: UInt64, _ timestamp: UInt32, _ header: UInt8, marker: Bool) -> RTCSRTP.Audio {
        .init(payload: Data([header, 1]), timestamp: timestamp, sequence: index, ssrc: 9, payloadType: 107, marker: marker)
    }
    receiver.push(packet(65534, UInt32.max - 2999, 0x65, marker: true), now: 0)
    #expect(receiver.takeReady(now: 20).count == 1)
    receiver.push(packet(65535, 0, 0x41, marker: false), now: 33)
    // Lost marker packet 65536, then one delta frame; both incomplete AUs must go.
    receiver.push(packet(65537, 3000, 0x41, marker: true), now: 66)
    #expect(receiver.takeReady(now: 166).isEmpty)
    #expect(receiver.takePLI(now: 166))
    receiver.push(packet(65538, 6000, 0x65, marker: true), now: 167)
    let ready = receiver.takeReady(now: 187)
    #expect(ready.count == 1 && ready[0].isKeyFrame && ready[0].timestamp == 6000)
    #expect(receiver.bufferedPackets == 0 && receiver.nextDeadline == nil)
}

/// Generated independently with Python cryptography's OpenSSL AESGCM, using
/// RFC 7714's nonce salt XOR (00 00 || SSRC || ROC || SEQ) and RTP header AAD.
@Test func outboundSRTPWrapMatchesIndependentOpenSSLGCMVectorsAndRepairBytes() throws {
    let expected: [[String]] = [
        ["80ebfffe1020304012345678bc573ac2b48466962e296ebe532717c1e2fec4d0e7fa",
         "80ebffff10203040123456789a1088f3f21016a3ded5fa2aa7ec359cc61ae3adb351",
         "80eb00001020304012345678f526a661ffdaece5016a9144f2169ce7d11753603b12",
         "80eb00011020304012345678d5ecb202f96bd244940d9a1216d9a6643bb93fdfdba7"],
        ["80ebfffe10203040123456788c226f12fed782c34e8e73e5429d4450ed3128282843",
         "80ebffff1020304012345678512861a8d3f98e4cdaa6ec57fe72370189d1a6d5c654",
         "80eb000010203040123456785cd14ca9f0286ed0a7b97b096ae32dd081504e130556",
         "80eb000110203040123456787ebfb9ab99f285bccbb8d980a798cfc4b68a8d1e8349"]
    ]
    for (row, keySize) in [16, 32].enumerated() {
        let sender = try RTCSRTP(sessionKey: Data((0..<keySize).map(UInt8.init)), sessionSalt: Data(0..<12))
        let cache = RTCVideoRepairCache()
        var packets: [Data] = []
        for (offset, index) in [UInt64(65534),65535,65536,65537].enumerated() {
            let packet = try sender.protectAudio(payload: Data([0x65,1,2,3,4,5]), payloadType: 107,
                ssrc: 0x12345678, timestamp: 0x10203040, index: index, marker: true)
            let hex = packet.map { String(format: "%02x", $0) }.joined()
            #expect(hex == expected[row][offset])
            cache.remember(sequence: UInt16(truncatingIfNeeded: index), packet: packet, now: UInt64(offset))
            packets.append(packet)
        }
        #expect(cache.repairs([65535], now: 10) == [packets[1]])
        #expect(cache.repairs([0], now: 11) == [packets[2]])
    }
}
