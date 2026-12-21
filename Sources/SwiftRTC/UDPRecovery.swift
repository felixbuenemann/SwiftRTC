// Ported from the user-owned WatchGPT SwiftRTC stack (5c0d1044f9a6).
// Teamz changes and provenance are documented in docs/rtc.md.
import Network

/// A burst of UDP errors gets one bounded grace period, not a new deadline for
/// every failed packet. This does not refresh the engine's ICE consent timer.
struct RTCUDPRecovery: Sendable {
    static let graceMilliseconds: UInt64 = 6_000
    /// How long a running call may look for a new network path. The engine's
    /// consent check allows 30 seconds without an answer.
    static let migrationMilliseconds: UInt64 = 25_000
    private(set) var deadline: UInt64?
    private(set) var restartAttempts = 0

    mutating func begin(now: UInt64, grace: UInt64 = RTCUDPRecovery.graceMilliseconds) -> UInt64 {
        if let deadline { return deadline }
        let value = now + grace
        deadline = value
        return value
    }
    mutating func received() { deadline = nil; restartAttempts = 0 }
    func expired(now: UInt64) -> Bool { deadline.map { now >= $0 } ?? false }

    mutating func reserveRestart(now: UInt64) -> UInt64? {
        guard let deadline, restartAttempts < 2 else { return nil }
        let delay: UInt64 = restartAttempts == 0 ? 250 : 1000
        guard now + delay < deadline else { return nil }
        restartAttempts += 1
        return delay
    }

    static func isTemporary(_ error: NWError) -> Bool {
        guard case .posix(let code) = error else { return false }
        return switch code {
        case .EHOSTUNREACH, .ENETUNREACH, .ENETDOWN, .EADDRNOTAVAIL,
             .ENOBUFS, .EAGAIN, .ECONNRESET, .ECONNREFUSED, .ETIMEDOUT: true
        default: false
        }
    }
}

/// Moves a running call to a new UDP socket when its network path goes away,
/// its socket fails, or the selected route goes quiet. ICE, DTLS and SRTP state
/// stay; the new socket asks the peer for consent on the same remote candidate.
///
/// Teams sends no audio during DTX or while the remote party is muted, so
/// liveness is any inbound datagram, including the answers to the consent
/// checks sent every 5 s. A Teams media server may not follow a new local
/// address without an ICE restart, so a move counts as done only when the peer
/// answers a consent check sent after it began. A peer that never does still
/// ends the call through the engine's 30 s consent expiry.
struct RTCSocketMigration: Sendable {
    struct Policy: Sendable {
        /// Longer than one consent interval plus its answer.
        var quietMilliseconds: UInt64 = 8_000
        /// A short blip heals on the same socket; a quiet route first gets a
        /// consent probe on it.
        var pathMilliseconds: UInt64 = 1_000
        var probeMilliseconds: UInt64 = 2_000
        /// Waits after each new socket, doubling up to the maximum.
        var backoffMilliseconds: UInt64 = 2_000
        var maximumBackoffMilliseconds: UInt64 = 8_000
        var maximumSockets = 5
        var windowMilliseconds = RTCUDPRecovery.migrationMilliseconds
    }
    enum Trigger: String, Sendable {
        case pathLost = "path lost", pathChanged = "path changed", quiet, socketFailed = "socket failed"
    }
    var policy: Policy
    private(set) var since: UInt64?
    /// New sockets in this move, and over the call.
    private(set) var sockets = 0, swaps: UInt64 = 0, recoveries: UInt64 = 0
    private(set) var nextReplacement: UInt64?
    var active: Bool { since != nil }
    /// The move may open no more sockets and waits for consent or its expiry.
    var exhausted: Bool { since != nil && nextReplacement == nil }

    init(policy: Policy = .init()) { self.policy = policy }

    /// Starts a move, or brings the next socket forward when the current one
    /// failed or a new path appeared. Returns true when a move started.
    @discardableResult mutating func begin(_ trigger: Trigger, now: UInt64) -> Bool {
        let delay: UInt64 = switch trigger {
        case .socketFailed: 0
        case .pathChanged, .pathLost: policy.pathMilliseconds
        case .quiet: policy.probeMilliseconds
        }
        guard let since else { since = now; sockets = 0; nextReplacement = now + delay; return true }
        if trigger == .socketFailed || trigger == .pathChanged, canReplace(now: now, since: since) {
            nextReplacement = min(nextReplacement ?? .max, now + (trigger == .socketFailed ? 0 : delay))
        }
        return false
    }
    /// Whether a new socket is due now. Reserves it and schedules the next.
    mutating func takeReplacement(now: UInt64) -> Bool {
        guard let since, let next = nextReplacement, now >= next else { return false }
        guard canReplace(now: now, since: since) else { nextReplacement = nil; return false }
        sockets += 1; swaps &+= 1
        nextReplacement = now + min(policy.maximumBackoffMilliseconds, policy.backoffMilliseconds << UInt64(min(sockets - 1, 16)))
        return true
    }
    /// Ends the move once the peer answered a consent check sent after it began.
    /// Every move sends a new check, which replaces the transaction an answer
    /// must match. Returns how long it took.
    mutating func confirm(consentAt: UInt64?, now: UInt64) -> UInt64? {
        guard let since, let consentAt, consentAt >= since else { return nil }
        self.since = nil; nextReplacement = nil; recoveries &+= 1
        return now - min(now, since)
    }
    /// When a running call that is not moving should next look at its route.
    func quietCheck(lastInbound: UInt64) -> UInt64 { lastInbound + policy.quietMilliseconds }
    func isQuiet(lastInbound: UInt64, now: UInt64) -> Bool { now >= quietCheck(lastInbound: lastInbound) }
    private func canReplace(now: UInt64, since: UInt64) -> Bool {
        sockets < policy.maximumSockets && now < since + policy.windowMilliseconds
    }
}
