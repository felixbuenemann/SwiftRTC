import Foundation

/// Tracks recent RFC 3550 CSRCs on the accepted audio stream using the transport clock.
struct RTCAudioContributors {
    private static let maximumSources = 64
    private static let updateInterval: UInt64 = 200
    private static let hangover: UInt64 = 800

    private var lastHeard: [UInt32: UInt64] = [:]
    private var published: [UInt32] = []
    private var lastUpdate: UInt64?
    private(set) var nextUpdate: UInt64?

    mutating func observe(_ sources: Data, now: UInt64) {
        guard sources.count.isMultiple(of: 4) else { return }
        sources.withUnsafeBytes { (bytes: UnsafeRawBufferPointer) in
            for offset in stride(from: 0, to: bytes.count, by: 4) {
                let source = UInt32(bigEndian: bytes.loadUnaligned(fromByteOffset: offset, as: UInt32.self))
                guard source != 0, lastHeard[source] != nil || lastHeard.count < Self.maximumSources else { continue }
                lastHeard[source] = now
            }
        }
        if nextUpdate == nil, !lastHeard.isEmpty {
            nextUpdate = lastUpdate.map { max(now, $0 + Self.updateInterval) } ?? now
        }
    }

    /// Keep a still-speaking source in front while other voices overlap.
    /// The empty snapshot clears stale indicators even when RTP falls silent.
    mutating func update(now: UInt64) -> [UInt32]? {
        guard let nextUpdate, now >= nextUpdate else { return nil }
        lastUpdate = now
        lastHeard = lastHeard.filter { now < $0.value + Self.hangover }
        self.nextUpdate = lastHeard.isEmpty ? nil : now + Self.updateInterval
        let continuing = published.filter { lastHeard[$0] != nil }
        let existing = Set(continuing)
        let newSources = lastHeard.filter { !existing.contains($0.key) }.sorted {
            $0.value == $1.value ? $0.key < $1.key : $0.value > $1.value
        }
        let active = continuing + newSources.map(\.key)
        guard active != published else { return nil }
        published = active
        return active
    }
}
