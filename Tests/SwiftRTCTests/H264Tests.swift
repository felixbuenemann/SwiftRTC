import Foundation
import Testing
@testable import SwiftRTC

private func nal(_ header: UInt8, _ size: Int) -> Data { Data([header]) + Data((0..<(size - 1)).map { UInt8(truncatingIfNeeded: $0) }) }
private func rtp(_ sequence: UInt64, timestamp: UInt32 = 90000, payload: Data, marker: Bool = false, ssrc: UInt32 = 9) -> RTCSRTP.Audio {
    RTCSRTP.Audio(payload: payload, timestamp: timestamp, sequence: sequence, ssrc: ssrc, payloadType: 107, marker: marker)
}

@Test func h264AVCCRejectsInvalidLengthsAndRoundTripsNALUnits() throws {
    let unit = try H264AccessUnit(nalUnits: [nal(0x67, 20), nal(0x68, 8), nal(0x65, 9000)], timestamp: 0xffff_fff0)
    #expect(try H264AccessUnit.avcc(unit.avcc, timestamp: unit.timestamp) == unit)
    #expect(unit.isKeyFrame)
    for invalid in [Data(), Data([0,0,0,0]), Data([255,255,255,255]), Data([0,0,0,2,0x65]), Data([0,0,0,1,0x80]), Data([0,0,0,1,0x7c])] {
        #expect(throws: SwiftRTCError.self) { try H264AccessUnit.avcc(invalid, timestamp: 0) }
    }
    #expect(throws: SwiftRTCError.self) { try H264AccessUnit.avcc(Data([1,0x65]), lengthFieldBytes: 3, timestamp: 0) }
    #expect(try H264AccessUnit.avcc(Data([1,0x65]), lengthFieldBytes: 1, timestamp: 0).nalUnits == [Data([0x65])])
}

@Test func h264PacketizationHasExactRFC6184STAPAndFUAHeadersAndMarker() throws {
    let unit = try H264AccessUnit(nalUnits: [Data([0x67,1]), Data([0x68,2]), Data([0x65,3,4,5,6,7,8,9,10,11])], timestamp: 7)
    let packets = try H264Packetizer.packetize(unit, maximumPayloadBytes: 9)
    #expect(packets.map(\.data) == [Data([0x78,0,2,0x67,1,0,2,0x68,2]), Data([0x7c,0x85,3,4,5,6,7,8,9]), Data([0x7c,0x45,10,11])])
    #expect(packets.map(\.marker) == [false,false,true])
    #expect(try H264Packetizer.reassemble(packets.map(\.data), timestamp: 7) == unit)
    for mtu in [3, 4, 50, 1172, 1400] {
        let original = try H264AccessUnit(nalUnits: [nal(0x67, 30), nal(0x68, 10), nal(0x65, 600)], timestamp: 123)
        let pieces = try H264Packetizer.packetize(original, maximumPayloadBytes: mtu)
        #expect(pieces.allSatisfy { $0.data.count <= mtu })
        #expect(pieces.filter(\.marker).count == 1)
        #expect(try H264Packetizer.reassemble(pieces.map(\.data), timestamp: 123) == original)
    }
}

@Test func h264ReassemblyRejectsMalformedAggregationAndFragmentation() {
    let invalid: [[Data]] = [
        [Data()], [Data([0x80])], [Data([0x78])], [Data([0x78,0,0])], [Data([0x78,0,3,0x67])],
        [Data([0x78,0,1,0x78])], [Data([0x7c,0xc5,1])], [Data([0x7c,0xa5,1])],
        [Data([0x7c,0x05,1])], [Data([0x7c,0x85])], [Data([0x7c,0x85,1])],
        [Data([0x7c,0x85,1]),Data([0x5c,0x45,2])], [Data([0x7c,0x85,1]),Data([0x65,2])],
        [Data([0x7c,0x85,1]),Data([0x7c,0x85,2])], [Data([0x79,0])], [Data([0x7d,0])]
    ]
    for packets in invalid { #expect(throws: SwiftRTCError.self) { try H264Packetizer.reassemble(packets, timestamp: 0) } }
}

@Test func h264PacketBudgetIncludesEarlierNALUnitsAndMarkerFollowsTheLastNAL() throws {
    let slice = nal(0x65, H264Packetizer.maximumPackets)
    let finalNAL = nal(0x61, 3)
    let supported = try H264AccessUnit(nalUnits: [slice, finalNAL], timestamp: 7)
    let packets = try H264Packetizer.packetize(supported, maximumPayloadBytes: 3)
    #expect(packets.count == H264Packetizer.maximumPackets)
    #expect(packets[packets.count - 2].data[1] == 0x45)
    #expect(!packets[packets.count - 2].marker)
    #expect(packets.last == .init(data: finalNAL, marker: true))
    #expect(try H264Packetizer.reassemble(packets.map(\.data), timestamp: 7) == supported)

    let overBudget = try H264AccessUnit(nalUnits: [finalNAL, nal(0x65, H264Packetizer.maximumPackets + 1)], timestamp: 7)
    #expect(throws: SwiftRTCError.self) {
        try H264Packetizer.packetize(overBudget, maximumPayloadBytes: 3)
    }
}

@Test func h264ReceiverReordersRequestsBoundedRepairThenReassemblesExactly() throws {
    let unit = try H264AccessUnit(nalUnits: [nal(0x65, 4000)], timestamp: 90000)
    let packets = try H264Packetizer.packetize(unit, maximumPayloadBytes: 1000)
    let receiver = RTCH264Receiver(ssrc: 9, nack: true, pli: true)
    receiver.push(rtp(65534, payload: packets[0].data), now: 0)
    receiver.push(rtp(65536, payload: packets[2].data), now: 1)
    receiver.push(rtp(65537, payload: packets[3].data), now: 2)
    receiver.push(rtp(65538, payload: packets[4].data, marker: true), now: 3)
    #expect(receiver.takeReady(now: 20).isEmpty)
    #expect(receiver.takeNacks(now: 11) == [65535])
    #expect(receiver.takeNacks(now: 12).isEmpty)
    receiver.push(rtp(65535, payload: packets[1].data), now: 15)
    #expect(receiver.takeReady(now: 21) == [unit])
    #expect(receiver.bufferedPackets == 0 && receiver.nextDeadline == nil)
    #expect(!receiver.takePLI(now: 100))
}

@Test func h264LossDropsWholeFrameTriggersRateLimitedPLIAndRecovers() throws {
    let receiver = RTCH264Receiver(ssrc: 9, nack: true, pli: true)
    receiver.push(rtp(1, payload: Data([0x7c,0x85,1])), now: 0)
    receiver.push(rtp(3, payload: Data([0x7c,0x45,3]), marker: true), now: 1)
    #expect(receiver.nextDeadline == 11)
    #expect(receiver.takeNacks(now: 11) == [2])
    #expect(receiver.takeNacks(now: 41) == [2])
    #expect(receiver.takeNacks(now: 80).isEmpty)
    #expect(receiver.nextDeadline == 100)
    #expect(receiver.takeReady(now: 100).isEmpty)
    #expect(receiver.receivedFrames == 0)
    #expect(receiver.takePLI(now: 100))
    #expect(!receiver.takePLI(now: 100))
    receiver.push(rtp(4, timestamp: 93000, payload: Data([0x65,8]), marker: true), now: 101)
    #expect(receiver.takeReady(now: 121) == [try H264AccessUnit(nalUnits: [Data([0x65,8])], timestamp: 93000)])
    #expect(receiver.receivedFrames == 1)
    #expect(receiver.droppedFrames == 1 && receiver.nextDeadline == nil)
}

@Test func h264ReceiveFrameCountIncludesCompletePicturesWaitingForAKeyFrame() {
    let receiver = RTCH264Receiver(ssrc: 9, nack: false, pli: true)
    receiver.push(rtp(1, timestamp: 90000, payload: Data([0x67, 1]), marker: true), now: 0)
    #expect(receiver.takeReady(now: 20).isEmpty)
    #expect(receiver.receivedFrames == 0) // A parameter set alone carries no picture.
    receiver.push(rtp(2, timestamp: 93000, payload: Data([0x61, 2]), marker: true), now: 21)
    #expect(receiver.takeReady(now: 41).isEmpty)
    #expect(receiver.receivedFrames == 1)
}

@Test func h264ReceiverHealthSharesRTPSequenceCountsAndVideoClockWithRTCP() throws {
    let receiver = RTCH264Receiver(ssrc: 9, nack: true, pli: true)
    receiver.push(rtp(100, timestamp: 9_000, payload: Data([0x65, 1]), marker: true), now: 100)
    #expect(receiver.reception.jitterMilliseconds == nil)
    receiver.push(rtp(103, timestamp: 12_600, payload: Data([0x61, 2]), marker: true), now: 180)
    #expect(receiver.reception.expected == 4)
    #expect(receiver.reception.received == 2)
    #expect(receiver.reception.jitterMilliseconds == 2.5)
    let report = try #require(receiver.reportBlock(now: 180))
    #expect(report[4] == 128)
    #expect(receiver.reception.expected == 4 && receiver.reception.received == 2)
}

@Test func h264SequenceCountDoesNotHideAHoleWithAnOutOfRangePacket() {
    let receiver = RTCH264Receiver(ssrc: 9, nack: false, pli: true)
    receiver.push(rtp(100, timestamp: 0, payload: Data([0x65, 1]), marker: true), now: 0)
    #expect(receiver.takeReady(now: 20).count == 1)

    // Three unique packets are present, but not the three sequences 101...103
    // promised by the expected sequence and marker.
    receiver.push(rtp(102, payload: Data([0x7c, 0x85, 2])), now: 21)
    receiver.push(rtp(103, payload: Data([0x7c, 0x45, 3]), marker: true), now: 22)
    receiver.push(rtp(104, payload: Data([0x61, 4])), now: 23)
    #expect(receiver.takeReady(now: 23).isEmpty)
    #expect(receiver.nextDeadline == 121)
    #expect(receiver.takeReady(now: 121).isEmpty)
    #expect(receiver.bufferedPackets == 0 && receiver.droppedFrames == 1)
}

@Test func h264ReceiverBoundsHostileQueuesAndSeparatesSSRCs() throws {
    let receiver = RTCH264Receiver(ssrc: 9, nack: true, pli: true)
    receiver.push(rtp(1, payload: Data([0x65,1]), marker: true, ssrc: 10), now: 0)
    #expect(receiver.bufferedPackets == 0)
    for index in 0..<2000 { receiver.push(rtp(UInt64(index), timestamp: UInt32(index), payload: Data([0x65,1])), now: UInt64(index)) }
    #expect(receiver.bufferedPackets <= 4)
    #expect(receiver.droppedFrames > 0)
    _ = receiver.takeReady(now: 2200)
    #expect(receiver.bufferedPackets == 0)
}

@Test func videoRepairsKeepCiphertextAndBoundMemoryAgeRetriesAndRate() {
    let cache = RTCVideoRepairCache()
    for index in 0..<600 { cache.remember(sequence: UInt16(index), packet: Data(repeating: UInt8(truncatingIfNeeded: index), count: 1200), now: 0) }
    #expect(cache.count <= 500)
    #expect(cache.repairs([0], now: 1).isEmpty)
    let packet = Data(repeating: UInt8(truncatingIfNeeded: 599), count: 1200)
    #expect(cache.repairs([599,599], now: 1) == [packet])
    #expect(cache.repairs([599], now: 2) == [packet])
    #expect(cache.repairs([599], now: 3).isEmpty)
    #expect(cache.repairs([598], now: 300).isEmpty && cache.count == 0)
}

@Test func laterCompleteFrameDoesNotMakeBlockedPlayoutTimerSpin() {
    let receiver = RTCH264Receiver(ssrc: 9, nack: false, pli: true)
    receiver.push(rtp(1, timestamp: 0, payload: Data([0x7c,0x85,1])), now: 0)
    receiver.push(rtp(3, timestamp: 3000, payload: Data([0x65,1]), marker: true), now: 30)
    #expect(receiver.takeReady(now: 50).isEmpty)
    #expect(receiver.nextDeadline == 100)
    _ = receiver.takeReady(now: 100)
    _ = receiver.takePLI(now: 100) // The coordinator drains feedback in the same tick.
    #expect(receiver.nextDeadline.map { $0 > 100 } ?? true)
}

@Test func publicH264InputsNormalizeDataSlicesWithNonzeroStartIndices() throws {
    let slice = Data([0,0x65,7,8]).dropFirst()
    #expect(slice.startIndex == 1)
    let unit = try H264AccessUnit(nalUnits: [slice], timestamp: 0)
    #expect(unit.nalUnits[0].startIndex == 0)
    #expect(try H264Packetizer.packetize(unit).first?.data == Data([0x65,7,8]))
}

@Test func contiguousCompletedVideoBurstIsNotDiscarded() throws {
    let receiver = RTCH264Receiver(ssrc: 9, nack: true, pli: true)
    let key = try H264AccessUnit(nalUnits: [Data([0x67, 1]), Data([0x68, 2]), Data([0x65, 3])], timestamp: 1000)
    let packetized = try H264Packetizer.packetize(key, maximumPayloadBytes: 1200)
    receiver.push(rtp(1, timestamp: 1000, payload: packetized[0].data, marker: true), now: 0)
    #expect(receiver.takeReady(now: 20) == [key])
    var delivered: [H264AccessUnit] = []
    for i in 0..<6 {
        let timestamp = UInt32(2000 + i * 3000)
        receiver.push(rtp(UInt64(i + 2), timestamp: timestamp, payload: Data([0x41, UInt8(i)]), marker: true), now: UInt64(21 + i))
        delivered += receiver.takeReady(now: UInt64(21 + i))
    }
    #expect(delivered.count == 6)
    #expect(delivered.map(\.timestamp) == (0..<6).map { UInt32(2000 + $0 * 3000) })
    #expect(receiver.droppedFrames == 0 && receiver.recovery.frameLimit == 0 && !receiver.isWaitingForKeyFrame)
}

@Test func initialAndRecoveryKeyframesRetainReorderingWindow() throws {
    let receiver = RTCH264Receiver(ssrc: 9, nack: true, pli: true)
    let key = try H264AccessUnit(nalUnits: [Data([0x67, 1]), Data([0x68, 2]), nal(0x65, 35)], timestamp: 1000)
    let pieces = try H264Packetizer.packetize(key, maximumPayloadBytes: 12)
    #expect(pieces.count > 2)
    // The marker and FU tail arrive first. They must not be mistaken for a
    // complete initial access unit while earlier SPS/PPS and fragments reorder.
    for i in (1..<pieces.count).reversed() {
        receiver.push(rtp(UInt64(100 + i), timestamp: 1000, payload: pieces[i].data, marker: pieces[i].marker), now: 0)
        #expect(receiver.takeReady(now: 1).isEmpty)
    }
    receiver.push(rtp(100, timestamp: 1000, payload: pieces[0].data, marker: pieces[0].marker), now: 2)
    #expect(receiver.takeReady(now: 19).isEmpty)
    #expect(receiver.takeReady(now: 20) == [key])
    // Establish a missing packet and expire the incomplete frame.
    let start = UInt64(100 + pieces.count)
    receiver.push(rtp(start, timestamp: 2000, payload: Data([0x7c, 0x81, 1])), now: 21)
    receiver.push(rtp(start + 2, timestamp: 2000, payload: Data([0x7c, 0x41, 3]), marker: true), now: 22)
    #expect(receiver.takeReady(now: 121).isEmpty && receiver.isWaitingForKeyFrame)
    let recovery = try H264AccessUnit(nalUnits: key.nalUnits, timestamp: 3000)
    let recoveryPieces = try H264Packetizer.packetize(recovery, maximumPayloadBytes: 12)
    let base = start + 3
    for i in (1..<recoveryPieces.count).reversed() {
        receiver.push(rtp(base + UInt64(i), timestamp: 3000, payload: recoveryPieces[i].data, marker: recoveryPieces[i].marker), now: 122)
        #expect(receiver.takeReady(now: 123).isEmpty)
    }
    receiver.push(rtp(base, timestamp: 3000, payload: recoveryPieces[0].data), now: 124)
    #expect(receiver.takeReady(now: 141).isEmpty)
    #expect(receiver.takeReady(now: 142) == [recovery])
    let validPayloadBytes = (pieces + recoveryPieces).reduce(0) { $0 + $1.data.count } + 6
    #expect(receiver.recovery.receivedPayloadBytes == UInt64(validPayloadBytes))
    #expect(!receiver.isWaitingForKeyFrame)
}

@Test func establishedFrameWaitsForMissingEarlierFragments() throws {
    let receiver = RTCH264Receiver(ssrc: 9, nack: true, pli: true)
    receiver.push(rtp(1, timestamp: 1, payload: Data([0x65, 1]), marker: true), now: 0)
    _ = receiver.takeReady(now: 20)
    let unit = try H264AccessUnit(nalUnits: [nal(0x41, 25)], timestamp: 2)
    let pieces = try H264Packetizer.packetize(unit, maximumPayloadBytes: 12)
    for i in (1..<pieces.count).reversed() {
        receiver.push(rtp(UInt64(i + 2), timestamp: 2, payload: pieces[i].data, marker: pieces[i].marker), now: 21)
        #expect(receiver.takeReady(now: 21).isEmpty)
    }
    receiver.push(rtp(2, timestamp: 2, payload: pieces[0].data), now: 22)
    #expect(receiver.takeReady(now: 22) == [unit])
    #expect(receiver.droppedFrames == 0)
}

@Test func markedFrameWithGapAndExtraPacketDoesNotSpinDeadline() {
    let receiver = RTCH264Receiver(ssrc: 9, nack: false, pli: true)
    receiver.push(rtp(1, timestamp: 1, payload: Data([0x65, 1]), marker: true), now: 0)
    _ = receiver.takeReady(now: 20)
    receiver.push(rtp(2, timestamp: 2, payload: Data([0x41, 1])), now: 21)
    receiver.push(rtp(4, timestamp: 2, payload: Data([0x41, 2]), marker: true), now: 21)
    receiver.push(rtp(5, timestamp: 2, payload: Data([0x41, 3])), now: 21)
    #expect(receiver.takeReady(now: 21).isEmpty)
    #expect(receiver.nextDeadline == 121)
    #expect(receiver.takeReady(now: 121).isEmpty)
    #expect(receiver.droppedFrames == 1)
}
