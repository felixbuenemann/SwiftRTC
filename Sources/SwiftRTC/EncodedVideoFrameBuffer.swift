#if canImport(Network) && !os(watchOS)
import Foundation

/// Bounded per-source FIFOs with a single coalesced wakeup. Pulling takes one
/// unit per ready source, so a hot stream cannot starve a slower stream.
final class EncodedVideoFrameBuffer: @unchecked Sendable {
    struct Identity: Hashable { let ssrc: UInt32; let mid: String }
    private struct Pending { let value: AppleRTCTransport.VideoUnit; let bytes: Int }
    private final class Source {
        var generation: UInt64
        var ordinal: UInt64
        var sequence: UInt64 = 0
        var bytes = 0
        var units: [Pending] = []
        init(generation: UInt64, ordinal: UInt64) {
            self.generation = generation; self.ordinal = ordinal; units.reserveCapacity(8)
        }
    }
    static let maximumUnitsPerSource = 8
    static let maximumBytesPerSource = 2 * 1024 * 1024, maximumBytes = 8 * 1024 * 1024
    let wakeups: AsyncStream<Void>
    private let output: AsyncStream<Void>.Continuation
    private let lock = NSLock()
    private var sources: [Identity: Source] = [:]
    private var order: [Identity] = []
    private var cursor = 0, totalBytes = 0
    private var wakePending = false, closed = false
    init() {
        let pair = AsyncStream<Void>.makeStream(bufferingPolicy: .bufferingNewest(1))
        wakeups = pair.stream; output = pair.continuation
    }
    func yield(_ unit: H264AccessUnit, ssrc: UInt32, mid: String, generation: UInt64, ordinal: UInt64,
               presentationMID: String? = nil) {
        lock.withLock {
            guard !closed else { return }
            let id = Identity(ssrc: ssrc, mid: mid)
            if sources[id] == nil {
                guard RTCVideoReceiveCapacity.acceptsNewSource(count: sources.count,
                    hasPresentation: mid == presentationMID || order.contains { $0.mid == presentationMID }) else { return }
                sources[id] = Source(generation: generation, ordinal: ordinal); order.append(id)
            }
            let source = sources[id]!
            if source.generation != generation || source.ordinal != ordinal {
                guard generation >= source.generation, ordinal >= source.ordinal else { return }
                totalBytes -= source.bytes; source.bytes = 0; source.units.removeAll(keepingCapacity: true)
                source.generation = generation; source.ordinal = ordinal; source.sequence = 0
            }
            source.sequence &+= 1
            let bytes = unit.nalUnits.reduce(0) { $0 + $1.count }
            // On local overflow discard that source's backlog; sequence numbers
            // expose the gap, and no unrelated stream loses queued media.
            if source.units.count >= Self.maximumUnitsPerSource || source.bytes + bytes > Self.maximumBytesPerSource || totalBytes + bytes > Self.maximumBytes {
                totalBytes -= source.bytes; source.bytes = 0; source.units.removeAll(keepingCapacity: true)
            }
            if bytes <= Self.maximumBytesPerSource && totalBytes + bytes <= Self.maximumBytes {
                let frame = AppleRTCTransport.VideoUnit(unit: unit, ssrc: ssrc, mid: mid, generation: generation, ordinal: ordinal, sequence: source.sequence)
                source.units.append(Pending(value: frame, bytes: bytes)); source.bytes += bytes; totalBytes += bytes
            }
            signalIfNeeded()
        }
    }
    /// Called after a wakeup. Takes at most one unit per source and re-arms
    /// one wakeup if more work remains; no access-unit history is republished.
    func takeBatch(maximumUnits: Int = .max) -> [AppleRTCTransport.VideoUnit] {
        guard maximumUnits > 0 else { return [] }
        return lock.withLock {
            wakePending = false
            guard !closed, !order.isEmpty else { return [] }
            var batch: [AppleRTCTransport.VideoUnit] = []
            batch.reserveCapacity(min(maximumUnits, order.count))
            let start = cursor % order.count
            cursor = (start + 1) % order.count
            for offset in 0..<order.count {
                let index = (start + offset) % order.count
                guard let source = sources[order[index]], !source.units.isEmpty else { continue }
                let next = source.units.removeFirst(); source.bytes -= next.bytes; totalBytes -= next.bytes
                batch.append(next.value)
                if batch.count == maximumUnits {
                    cursor = (index + 1) % order.count
                    break
                }
            }
            signalIfNeeded()
            return batch
        }
    }
    var occupancy: (sources: Int, units: Int, bytes: Int) {
        lock.withLock { (sources.count, sources.values.reduce(0) { $0 + $1.units.count }, totalBytes) }
    }
    func isCurrent(_ unit: AppleRTCTransport.VideoUnit) -> Bool {
        lock.withLock {
            let id = Identity(ssrc: unit.ssrc, mid: unit.mid)
            guard let source = sources[id] else { return false }
            return source.generation == unit.generation && source.ordinal == unit.ordinal
        }
    }

    func retire(mid: String) {
        lock.withLock {
            for id in order where id.mid == mid {
                if let source = sources.removeValue(forKey: id) { totalBytes -= source.bytes }
            }
            order.removeAll { $0.mid == mid }
            cursor = order.isEmpty ? 0 : cursor % order.count
        }
    }

    func retire(ssrc: UInt32, mid: String, ordinal: UInt64) {
        lock.withLock {
            let id = Identity(ssrc: ssrc, mid: mid)
            guard let source = sources[id], source.ordinal == ordinal else { return }
            sources[id] = nil
            totalBytes -= source.bytes
            order.removeAll { $0 == id }
            cursor = order.isEmpty ? 0 : cursor % order.count
        }
    }
    private func signalIfNeeded() {
        guard !closed, !wakePending, sources.values.contains(where: { !$0.units.isEmpty }) else { return }
        wakePending = true; output.yield(())
    }
    func finish() { lock.withLock { guard !closed else { return }; closed = true; sources = [:]; order = []; totalBytes = 0; output.finish() } }
}
#endif
