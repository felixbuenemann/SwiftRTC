#if !os(watchOS)
import Foundation
import Testing
@testable import SwiftRTC

@Test func burstOfSixSourcesDrainsInOrderWithoutGaps() throws {
    let buffer = EncodedVideoFrameBuffer()
    for frame in 1...4 {
        for source: UInt32 in 1...6 {
            let unit = try H264AccessUnit(nalUnits: [Data([frame == 1 ? 0x65 : 0x41, UInt8(frame)])], timestamp: UInt32(frame))
            buffer.yield(unit, ssrc: source, mid: String(source), generation: 0, ordinal: UInt64(source))
        }
    }
    #expect(buffer.occupancy.units == 24)
    for sequence: UInt64 in 1...4 {
        let batch = buffer.takeBatch()
        #expect(batch.count == 6 && Set(batch.map(\.ordinal)).count == 6)
        #expect(batch.allSatisfy { $0.sequence == sequence })
    }
    #expect(buffer.occupancy.units == 0 && buffer.occupancy.bytes == 0)
    buffer.finish()
}
@Test func boundedVideoBatchesRotateAcrossReadySourcesInFIFOOrder() throws {
    let buffer = EncodedVideoFrameBuffer()
    for frame in 1...4 {
        for source: UInt32 in 1...6 {
            let unit = try H264AccessUnit(nalUnits: [Data([frame == 1 ? 0x65 : 0x41, UInt8(frame)])], timestamp: UInt32(frame))
            buffer.yield(unit, ssrc: source, mid: String(source), generation: 0, ordinal: UInt64(source))
        }
    }

    var sequences: [UInt64: [UInt64]] = [:]
    for turn in 0..<6 {
        let batch = buffer.takeBatch(maximumUnits: 4)
        #expect(batch.map(\.ordinal) == (0..<4).map { UInt64((turn * 4 + $0) % 6 + 1) })
        for item in batch { sequences[item.ordinal, default: []].append(item.sequence) }
    }
    #expect(sequences.count == 6)
    #expect(sequences.values.allSatisfy { $0 == [1, 2, 3, 4] })
    #expect(buffer.occupancy.units == 0)
    buffer.finish()
}
@Test func byteAndSourceBoundsPreserveOtherSources() throws {
    let buffer = EncodedVideoFrameBuffer()
    let large = try H264AccessUnit(nalUnits: [Data([0x65]) + Data(repeating: 1, count: 1_048_575)], timestamp: 1)
    for source: UInt32 in 1...9 { buffer.yield(large, ssrc: source, mid: String(source), generation: 0, ordinal: UInt64(source)) }
    #expect(buffer.occupancy.bytes == EncodedVideoFrameBuffer.maximumBytes)
    #expect(buffer.occupancy.units == 8)
    let first = buffer.takeBatch()
    #expect(first.count == 8 && Set(first.map(\.ordinal)) == Set((1...8).map(UInt64.init)))
    buffer.yield(large, ssrc: 9, mid: "9", generation: 0, ordinal: 9)
    let recovered = buffer.takeBatch()
    #expect(recovered.count == 1 && recovered.first?.ordinal == 9 && recovered.first?.sequence == 2)
    for source: UInt32 in 10...20 { buffer.yield(large, ssrc: source, mid: String(source), generation: 0, ordinal: UInt64(source)) }
    #expect(buffer.occupancy.sources == 16 && buffer.occupancy.bytes <= EncodedVideoFrameBuffer.maximumBytes)
    buffer.retire(mid: "1")
    buffer.yield(large, ssrc: 20, mid: "20", generation: 1, ordinal: 20)
    #expect(buffer.occupancy.sources == 16 && buffer.occupancy.bytes <= EncodedVideoFrameBuffer.maximumBytes)
    buffer.finish()
}
#endif

#if !os(watchOS)
@Test func wakeupsRearmForPendingUnitsAndSurviveRetirement() async throws {
    let buffer = EncodedVideoFrameBuffer()
    let frame = try H264AccessUnit(nalUnits: [Data([0x65, 1])], timestamp: 1)
    buffer.yield(frame, ssrc: 1, mid: "1", generation: 0, ordinal: 1)
    buffer.yield(frame, ssrc: 1, mid: "1", generation: 0, ordinal: 1)
    var wake = buffer.wakeups.makeAsyncIterator()
    _ = try #require(await wake.next())
    #expect(buffer.takeBatch().first?.sequence == 1)
    _ = try #require(await wake.next())
    #expect(buffer.takeBatch().first?.sequence == 2)
    buffer.yield(frame, ssrc: 1, mid: "1", generation: 0, ordinal: 1)
    buffer.retire(mid: "1")
    buffer.yield(frame, ssrc: 2, mid: "1", generation: 1, ordinal: 2)
    _ = try #require(await wake.next())
    let replacement = try #require(buffer.takeBatch().first)
    #expect(replacement.generation == 1 && replacement.ordinal == 2 && replacement.sequence == 1)
    buffer.finish()
}
#endif
