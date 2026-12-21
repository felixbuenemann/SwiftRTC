import Foundation
import CryptoKit
import Testing
@testable import SwiftRTC

@Test func h264ReceiverReportsEmptyAndOversizedPayloadLengths() throws {
    let receiver = RTCH264Receiver(ssrc: 9, nack: true, pli: true)
    func packet(_ sequence: UInt64, bytes: Int, source: UInt32 = 9) -> RTCSRTP.Audio {
        let payload = bytes == 0 ? Data() : Data([0x65]) + Data(repeating: 1, count: bytes - 1)
        return .init(payload: payload, timestamp: 90000, sequence: sequence, ssrc: source, payloadType: 107, marker: true)
    }
    receiver.push(packet(1, bytes: 3000, source: 10), now: 0)
    #expect(receiver.recovery.maximumPayloadBytes == 0 && receiver.recovery.invalidPayload == 0)
    receiver.push(packet(1, bytes: 0), now: 0)
    receiver.push(packet(2, bytes: 1973), now: 1)
    let failed = receiver.recovery
    #expect(failed.invalidEmptyPayload == 1 && failed.invalidOversizedPayload == 1 && failed.invalidPayload == 2)
    #expect(failed.maximumPayloadBytes == 1973 && receiver.depacketizationFailures == 2 && receiver.bufferedPackets == 0)
    let valid = packet(3, bytes: 1400)
    receiver.push(valid, now: 2)
    #expect(receiver.takeReady(now: 22) == [try H264AccessUnit(nalUnits: [valid.payload], timestamp: valid.timestamp)])
    #expect(receiver.recovery.maximumPayloadBytes == 1973 && receiver.recovery.invalidPayload == 2)
}

/// Builds a fixture with the existing system AES-GCM helper rather than the
/// production sender, whose independent conservative payload cap stays 1400.
private func sizeWirePacket(_ payload: Data, sequence: UInt32, marker: Bool = true) throws -> Data {
    var header = Data([0x80, 107 | (marker ? 0x80 : 0)])
    header.rtc16(UInt16(truncatingIfNeeded: sequence)); header.rtc32(90000); header.rtc32(9)
    var nonce = Data([0, 0]); nonce.rtc32(9); nonce.rtc16(0); nonce.rtc32(sequence)
    return header + (try RTCCrypto.seal(payload, key: SymmetricKey(data: Data(repeating: 7, count: 16)), nonce: nonce, aad: header))
}
private func sizeSRTPReceiver() throws -> RTCSRTP {
    try RTCSRTP(sessionKey: Data(repeating: 7, count: 16), sessionSalt: Data(repeating: 0, count: 12))
}

@Test(arguments: [1401, 1444, 1972])
func h264ReceiverAcceptsAuthenticatedSingleNALAboveLocalSendBudget(bytes: Int) throws {
    let payload = Data([0x65]) + Data(repeating: 1, count: bytes - 1)
    let wire = try sizeWirePacket(payload, sequence: 1), srtp = try sizeSRTPReceiver()
    #expect(wire.count == bytes + 28 && wire.count <= RTCSRTP.maximumIncomingDatagramBytes)
    let packet = try #require(try srtp.unprotectAudio(wire))
    let receiver = RTCH264Receiver(ssrc: 9, nack: true, pli: true)
    receiver.push(packet, now: 0)
    #expect(receiver.takeReady(now: 20) == [try H264AccessUnit(nalUnits: [payload], timestamp: 90000)])
    #expect(receiver.recovery.maximumPayloadBytes == bytes && receiver.recovery.invalidPayload == 0)
    #expect(receiver.bufferedPackets == 0 && srtp.receiveStatistics.authenticated == 1)
}

@Test(arguments: [1401, 1972])
func h264ReceiverAssemblesAuthenticatedLargeFUAFragments(bytes: Int) throws {
    let start = Data([0x7c, 0x85]) + Data(repeating: 2, count: bytes - 2)
    let end = Data([0x7c, 0x45]) + Data(repeating: 3, count: bytes - 2)
    let expected = Data([0x65]) + Data(start.dropFirst(2)) + Data(end.dropFirst(2))
    let srtp = try sizeSRTPReceiver(), receiver = RTCH264Receiver(ssrc: 9, nack: true, pli: true)
    for (offset, payload) in [start, end].enumerated() {
        let wire = try sizeWirePacket(payload, sequence: UInt32(offset + 1), marker: offset == 1)
        receiver.push(try #require(try srtp.unprotectAudio(wire)), now: UInt64(offset))
    }
    #expect(receiver.takeReady(now: 21) == [try H264AccessUnit(nalUnits: [expected], timestamp: 90000)])
    #expect(receiver.recovery.maximumPayloadBytes == bytes && receiver.recovery.invalidPayload == 0)
    #expect(receiver.bufferedPackets == 0 && srtp.receiveStatistics.authenticated == 2)
}

@Test func h264ReceiveSizeCorrectionPreservesWireAndOutboundLimits() throws {
    #expect(RTCSRTP.maximumIncomingDatagramBytes == 2000 && RTCSRTP.maximumIncomingRTPPayloadBytes == 1972)
    let over = Data([0x65]) + Data(repeating: 1, count: 1972)
    let srtp = try sizeSRTPReceiver()
    let wire = try sizeWirePacket(over, sequence: 1)
    #expect(wire.count == 2001)
    #expect(try srtp.unprotectAudio(wire) == nil)
    #expect(srtp.receiveStatistics.authenticated == 0 && srtp.receiveStatistics.malformedPackets == 1)
    let outbound = Data([0x65]) + Data(repeating: 1, count: 1400)
    #expect(throws: SwiftRTCError.self) {
        try srtp.protectAudio(payload: outbound, payloadType: 107, ssrc: 9, timestamp: 0, index: 1)
    }
    #expect(throws: SwiftRTCError.self) {
        try H264Packetizer.packetize(H264AccessUnit(nalUnits: [outbound], timestamp: 0), maximumPayloadBytes: 1401)
    }
}

@Test func h264LargerReceivePayloadsRetainTheOneMiBAssemblyBudget() {
    let receiver = RTCH264Receiver(ssrc: 9, nack: true, pli: true)
    let payload = Data([0x65]) + Data(repeating: 1, count: 1971)
    let fitting = 1_048_576 / payload.count
    for sequence in 1...fitting {
        receiver.push(.init(payload: payload, timestamp: 90000, sequence: UInt64(sequence), ssrc: 9, payloadType: 107), now: 0)
    }
    #expect(receiver.bufferedPackets == fitting && receiver.recovery.packetLimit == 0)
    receiver.push(.init(payload: payload, timestamp: 90000, sequence: UInt64(fitting + 1), ssrc: 9, payloadType: 107), now: 0)
    #expect(receiver.bufferedPackets == 0 && receiver.recovery.packetLimit == 1 && receiver.droppedFrames == 1)
}
