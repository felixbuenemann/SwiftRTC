// Ported from the user-owned WatchGPT SwiftRTC stack (fff609d).
import Foundation

/// Formats timed events for the bounded diagnostics log: wall-clock times as "mm:ss.s",
/// so that events from the transport and the audio graph can be lined up.
package enum DiagnosticTimeline {
    package static func clock(_ date: Date) -> String {
        let seconds = date.timeIntervalSince1970
        let minute = Int(seconds / 60) % 60, second = seconds.truncatingRemainder(dividingBy: 60)
        return String(format: "%02d:%04.1f", minute, second)
    }
    /// The items joined after the prefix, split into lines of at most `limit` bytes, at
    /// most `lines` of them. A cut-off list ends in "…".
    package static func lines(_ prefix: String, _ items: [String], limit: Int = 210, lines: Int = 3) -> [String] {
        guard !items.isEmpty else { return [] }
        var output: [String] = [], line = prefix
        for item in items {
            if line.utf8.count + item.utf8.count + 1 > limit {
                if output.count + 1 == lines { output.append(line + " …"); return output }
                output.append(line); line = prefix
            }
            line += " " + item
        }
        output.append(line)
        return output
    }
}
