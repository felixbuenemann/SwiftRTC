#if !os(watchOS)
import CoreMedia
import Foundation

/// Compressed-data bridge between CoreMedia sample buffers (VideoToolbox's encoder
/// output and decoder input) and RTP access units. It copies compressed bytes only.
public final class H264SampleBufferBridge {
    private var sps: Data?
    private var pps: Data?
    private var latestTimestamp: Int64?
    private var cachedFormat: CMFormatDescription?
    public init() {}

    /// Extracts AVCC and prepends SPS/PPS to IDR access units for in-band decoder setup.
    public static func accessUnit(from sample: CMSampleBuffer) throws -> H264AccessUnit {
        guard CMSampleBufferDataIsReady(sample), CMSampleBufferGetNumSamples(sample) == 1,
              let format = CMSampleBufferGetFormatDescription(sample),
              CMFormatDescriptionGetMediaSubType(format) == kCMVideoCodecType_H264,
              let block = CMSampleBufferGetDataBuffer(sample) else { throw SwiftRTCError("Expected a ready H.264 sample buffer.") }
        let presentation = CMSampleBufferGetPresentationTimeStamp(sample)
        guard presentation.isNumeric, presentation.timescale > 0 else { throw SwiftRTCError("H.264 sample needs a numeric presentation timestamp.") }
        var count = 0, lengthBytes: Int32 = 0
        let status = CMVideoFormatDescriptionGetH264ParameterSetAtIndex(format, parameterSetIndex: 0,
            parameterSetPointerOut: nil, parameterSetSizeOut: nil, parameterSetCountOut: &count, nalUnitHeaderLengthOut: &lengthBytes)
        guard status == noErr, count >= 2, count <= 32 else { throw SwiftRTCError("H.264 format is missing parameter sets.") }
        let size = CMBlockBufferGetDataLength(block)
        guard size > 0, size <= 1_049_600 else { throw SwiftRTCError("Encoded H.264 sample exceeds the frame budget.") }
        let ticks = CMTimeConvertScale(presentation, timescale: 90000, method: .roundHalfAwayFromZero).value
        let timestamp = UInt32(truncatingIfNeeded: ticks)
        let unit: H264AccessUnit
        var available = 0
        var pointer: UnsafeMutablePointer<CChar>?
        let mapped = CMBlockBufferGetDataPointer(block, atOffset: 0, lengthAtOffsetOut: &available,
                                                 totalLengthOut: nil, dataPointerOut: &pointer)
        if mapped == kCMBlockBufferNoErr, available == size, let pointer {
            // The AVCC parser copies each NAL into owned Data before the block is released.
            unit = try withExtendedLifetime(block) {
                let bytes = UnsafeRawBufferPointer(start: pointer, count: size)
                return try H264AccessUnit.avccBytes(bytes, lengthFieldBytes: Int(lengthBytes), timestamp: timestamp)
            }
        } else {
            var bytes = Data(count: size)
            let copied = bytes.withUnsafeMutableBytes {
                CMBlockBufferCopyDataBytes(block, atOffset: 0, dataLength: size, destination: $0.baseAddress!)
            }
            guard copied == kCMBlockBufferNoErr else { throw SwiftRTCError("Could not extract compressed H.264 data.") }
            unit = try H264AccessUnit.avcc(bytes, lengthFieldBytes: Int(lengthBytes), timestamp: timestamp)
        }
        guard unit.isKeyFrame else { return unit }
        var parameters: [Data] = []
        for index in 0..<count {
            var pointer: UnsafePointer<UInt8>?, length = 0
            let status = CMVideoFormatDescriptionGetH264ParameterSetAtIndex(format, parameterSetIndex: index,
                parameterSetPointerOut: &pointer, parameterSetSizeOut: &length, parameterSetCountOut: nil, nalUnitHeaderLengthOut: nil)
            guard status == noErr, let pointer, length > 0, length <= 65535 else { throw SwiftRTCError("Invalid H.264 parameter set.") }
            let parameter = Data(bytes: pointer, count: length)
            if [7,8].contains(parameter[0] & 31), !unit.nalUnits.contains(parameter) { parameters.append(parameter) }
        }
        return try H264AccessUnit(nalUnits: parameters + unit.nalUnits, timestamp: unit.timestamp)
    }

    /// Maintains in-band SPS/PPS per remote SSRC. Use a distinct bridge for each stream.
    public func sampleBuffer(from accessUnit: H264AccessUnit) throws -> CMSampleBuffer {
        let prefixSize = MemoryLayout<UInt32>.size
        var size = 0
        for unit in accessUnit.nalUnits {
            if [7,8].contains(unit[0] & 31), unit.count > 65535 { throw SwiftRTCError("Oversized H.264 parameter set.") }
            if unit[0] & 31 == 7, sps != unit { sps = unit; cachedFormat = nil }
            if unit[0] & 31 == 8, pps != unit { pps = unit; cachedFormat = nil }
            size += prefixSize + unit.count
        }
        let format = try formatDescription()
        var block: CMBlockBuffer?
        let allocated = CMBlockBufferCreateWithMemoryBlock(allocator: kCFAllocatorDefault, memoryBlock: nil,
            blockLength: size, blockAllocator: kCFAllocatorDefault, customBlockSource: nil, offsetToData: 0,
            dataLength: size, flags: kCMBlockBufferAssureMemoryNowFlag, blockBufferOut: &block)
        guard allocated == kCMBlockBufferNoErr, let block else { throw SwiftRTCError("Could not allocate compressed H.264 block.") }

        // Assemble AVCC directly in the single CoreMedia-owned memory block.
        var available = 0
        var pointer: UnsafeMutablePointer<CChar>?
        let mapped = CMBlockBufferGetDataPointer(block, atOffset: 0, lengthAtOffsetOut: &available,
                                                 totalLengthOut: nil, dataPointerOut: &pointer)
        guard mapped == kCMBlockBufferNoErr, available == size, let pointer else {
            throw SwiftRTCError("Could not populate compressed H.264 block.")
        }
        var destination = UnsafeMutableRawPointer(pointer)
        for unit in accessUnit.nalUnits {
            // An earlier NAL can leave the next prefix unaligned.
            withUnsafeBytes(of: UInt32(unit.count).bigEndian) { length in
                destination.copyMemory(from: length.baseAddress!, byteCount: prefixSize)
            }
            destination += prefixSize
            unit.withUnsafeBytes { bytes in
                destination.copyMemory(from: bytes.baseAddress!, byteCount: bytes.count)
            }
            destination += unit.count
        }
        var sample: CMSampleBuffer?
        let timestamp = latestTimestamp.map { $0 + Int64(Int32(bitPattern: accessUnit.timestamp &- UInt32(truncatingIfNeeded: $0))) } ?? Int64(accessUnit.timestamp)
        var timing = CMSampleTimingInfo(duration: .invalid, presentationTimeStamp: CMTime(value: timestamp, timescale: 90000), decodeTimeStamp: .invalid)
        let created = CMSampleBufferCreateReady(allocator: kCFAllocatorDefault, dataBuffer: block, formatDescription: format,
            sampleCount: 1, sampleTimingEntryCount: 1, sampleTimingArray: &timing, sampleSizeEntryCount: 1,
            sampleSizeArray: &size, sampleBufferOut: &sample)
        guard created == noErr, let sample else { throw SwiftRTCError("Could not create H.264 sample buffer.") }
        latestTimestamp = timestamp
        return sample
    }
    private func formatDescription() throws -> CMFormatDescription {
        if let cachedFormat { return cachedFormat }
        guard let sps, let pps else { throw SwiftRTCError("Waiting for H.264 SPS/PPS; request a keyframe.") }
        var format: CMFormatDescription?
        let status = sps.withUnsafeBytes { spsBytes in pps.withUnsafeBytes { ppsBytes in
            let pointers = [spsBytes.bindMemory(to: UInt8.self).baseAddress!, ppsBytes.bindMemory(to: UInt8.self).baseAddress!]
            let sizes = [sps.count, pps.count]
            return pointers.withUnsafeBufferPointer { pointers in sizes.withUnsafeBufferPointer { sizes in
                CMVideoFormatDescriptionCreateFromH264ParameterSets(allocator: kCFAllocatorDefault, parameterSetCount: 2,
                    parameterSetPointers: pointers.baseAddress!, parameterSetSizes: sizes.baseAddress!, nalUnitHeaderLength: 4,
                    formatDescriptionOut: &format)
            } }
        } }
        guard status == noErr, let format else { throw SwiftRTCError("Could not create an H.264 decoder format (\(status)).") }
        cachedFormat = format
        return format
    }
}
#endif
