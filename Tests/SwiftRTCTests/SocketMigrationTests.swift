import Foundation
import Synchronization
import Testing
@testable import SwiftRTC

@Test func quietRouteIsProbedBeforeANewSocketAndConsentEndsTheMove() {
    var migration = RTCSocketMigration()
    // DTX or a muted remote party sends nothing; consent answers every 5 s keep it alive.
    #expect(!migration.isQuiet(lastInbound: 10_000, now: 17_999))
    #expect(migration.isQuiet(lastInbound: 10_000, now: 18_000))
    let r1 = migration.begin(.quiet, now: 18_000)
    #expect(r1)
    let r2 = migration.begin(.quiet, now: 18_100)
    #expect(!r2)
    #expect(migration.nextReplacement == 20_000)
    let r3 = migration.takeReplacement(now: 19_999)
    #expect(!r3)
    // An answer to a check sent before the move proves nothing.
    let r4 = migration.confirm(consentAt: 17_000, now: 19_000)
    #expect(r4 == nil)
    let r5 = migration.confirm(consentAt: 17_999, now: 19_000)
    #expect(r5 == nil)
    let r6 = migration.confirm(consentAt: 18_050, now: 18_060)
    #expect(r6 == 60)
    #expect(!migration.active && migration.swaps == 0 && migration.recoveries == 1)
}

@Test func socketMovesAreBoundedWithBackoffAndAWindow() {
    var migration = RTCSocketMigration()
    let r7 = migration.begin(.pathLost, now: 0)
    #expect(r7)
    var opened: [UInt64] = []
    for now in stride(from: UInt64(0), through: 40_000, by: 50) where migration.takeReplacement(now: now) { opened.append(now) }
    // 1 s, then 2, 4, 8 and 8 s apart; five sockets at most.
    #expect(opened == [1_000, 3_000, 7_000, 15_000, 23_000])
    #expect(migration.exhausted && migration.active && migration.swaps == 5)
    let r8 = migration.confirm(consentAt: 30_000, now: 30_000)
    #expect(r8 == 30_000)
    #expect(!migration.exhausted)

    var window = RTCSocketMigration(policy: .init(maximumSockets: 100))
    window.begin(.pathLost, now: 0)
    var last: UInt64 = 0
    for now in stride(from: UInt64(0), through: 60_000, by: 50) where window.takeReplacement(now: now) { last = now }
    #expect(last < RTCUDPRecovery.migrationMilliseconds && window.exhausted)
}

@Test func failedSocketIsReplacedAtOnceAndANewPathBringsTheNextSocketForward() {
    var migration = RTCSocketMigration()
    let r9 = migration.begin(.socketFailed, now: 500)
    #expect(r9)
    let r10 = migration.takeReplacement(now: 500)
    #expect(r10)
    #expect(migration.nextReplacement == 2_500)
    let r11 = migration.begin(.socketFailed, now: 600)
    #expect(!r11)
    let r12 = migration.takeReplacement(now: 600)
    #expect(r12)
    let r13 = migration.begin(.pathChanged, now: 700)
    #expect(!r13)
    #expect(migration.nextReplacement == 1_700)
    #expect(migration.sockets == 2)
}

@Test func blipHealsOnTheSameSocketWhenThePeerAnswersFirst() {
    var migration = RTCSocketMigration()
    let r14 = migration.begin(.pathChanged, now: 100)
    #expect(r14)
    let r15 = migration.confirm(consentAt: 140, now: 140)
    #expect(r15 == 40)
    let r16 = migration.takeReplacement(now: 5_000)
    #expect(!r16)
    #expect(migration.swaps == 0)
}

@Test func uDPRecoveryLetsARunningCallWaitLongerThanACandidate() {
    var recovery = RTCUDPRecovery()
    let r17 = recovery.begin(now: 100, grace: RTCUDPRecovery.migrationMilliseconds)
    #expect(r17 == 25_100)
    #expect(RTCUDPRecovery.migrationMilliseconds < 30_000)
}

@Test func consentCheckNominatesOnlyWhenControlling() throws {
    let configuration = NativeRTCSession.Configuration(videoEnabled: false, dataChannelEnabled: false)
    let caller = try NativeRTCSession(configuration: configuration)
    let callee = try NativeRTCSession(configuration: configuration)
    let answer = try callee.answerOffer(withCandidate(try caller.makeOffer(), port: 23456)).sdp
    _ = try caller.applyAnswer(withCandidate(answer, port: 23457))
    try caller.addRoute(id: 1, remoteAddress: Data([127, 0, 0, 1]), port: 23457, now: 0)
    try callee.addRoute(id: 2, remoteAddress: Data([127, 0, 0, 1]), port: 23456, now: 0)
    func exchange(now: UInt64) throws {
        for event in caller.takeEvents() { if case .datagram(_, let packet) = event { try callee.receive(packet, route: 2, now: now) } }
        for event in callee.takeEvents() { if case .datagram(_, let packet) = event { try caller.receive(packet, route: 1, now: now) } }
    }
    for now in stride(from: UInt64(10), through: 1_000, by: 10) where caller.selectedRoute == nil || callee.selectedRoute == nil {
        try caller.tick(now: now); try callee.tick(now: now); try exchange(now: now)
    }
    try #require(caller.selectedRoute == 1 && callee.selectedRoute == 2)
    try exchange(now: 1_010)
    func check(_ session: NativeRTCSession) throws -> Data {
        try session.checkConsent(now: 1_020)
        return try #require(session.takeEvents().compactMap { event -> Data? in
            if case .datagram(_, let data) = event, data[0] < 4 { return data }; return nil
        }.first)
    }
    #expect(try RTCSTUN(check(caller)).value(0x0025) != nil)
    let calleeCheck = try check(callee)
    #expect(try RTCSTUN(calleeCheck).value(0x0025) == nil)
    // The peer answers, which is what confirms a moved socket.
    #expect(try #require(callee.consentAt) < 1_030)
    try caller.receive(calleeCheck, route: 1, now: 1_030)
    try exchange(now: 1_030)
    #expect(callee.consentAt == 1_030)
}

#if canImport(Network) && !os(watchOS)
/// Both ends on loopback host sockets. Adapted from WatchGPT's socket-swap test:
/// the running call moves to a new socket, then its socket goes silent both ways
/// and the quiet route moves it again; keys, counters and consent stay.
@Test(.enabled(if: ProcessInfo.processInfo.environment["TEAMZ_RTC_HOST_CANDIDATES"] == "1"))
func runningCallMovesToANewSocketAndKeepsItsKeys() async throws {
    let caller = try AppleRTCTransport(configuration: .init(videoEnabled: false, dataChannelEnabled: false))
    let callee = try AppleRTCTransport(configuration: .init(videoEnabled: false, dataChannelEnabled: false))
    let heard = Mutex<[Int]>([0, 0]), connected = Mutex<[Bool]>([false, false]), failures = Mutex<[String]>([])
    var listeners: [Task<Void, Never>] = []
    for (index, transport) in [caller, callee].enumerated() {
        listeners.append(Task {
            for await event in transport.events {
                switch event {
                case .rtc(.connected): connected.withLock { $0[index] = true }
                case .rtc(.opus): heard.withLock { $0[index] += 1 }
                case .failed(let message): failures.withLock { $0.append(message) }
                default: break
                }
            }
        })
    }
    let talker = Task {
        var frame: UInt64 = 0
        while !Task.isCancelled {
            if connected.withLock({ $0 == [true, true] }) {
                _ = try? await caller.sendOpus(Data([0xf8, 0xff, 0xfe]), timestamp: frame * 960)
                _ = try? await callee.sendOpus(Data([0xf8, 0xff, 0xfe]), timestamp: frame * 960)
                frame += 1
            }
            try? await Task.sleep(for: .milliseconds(20))
        }
    }
    defer { talker.cancel(); listeners.forEach { $0.cancel() } }
    func waitUntil(_ condition: () async throws -> Bool) async throws {
        let deadline = ContinuousClock.now.advanced(by: .seconds(6))
        while ContinuousClock.now < deadline {
            if try await condition() { return }
            try await Task.sleep(for: .milliseconds(20))
        }
        throw SwiftRTCError("Timed out: \(try await caller.snapshot().pathEvents)")
    }
    func bothHearMore() async throws {
        let before = heard.withLock { $0 }
        try await waitUntil { heard.withLock { $0[0] >= before[0] + 10 && $0[1] >= before[1] + 10 } }
    }
    do {
        let offer = try await caller.makeOfferWithHostCandidates()
        try await caller.applyAnswer(try await callee.answerOfferWithHostCandidates(offer))
        try await waitUntil { connected.withLock { $0 == [true, true] } }
        try await bothHearMore()

        await caller.replaceSocketForTesting()
        try await waitUntil { let s = try await caller.snapshot(); return s.socketSwaps == 1 && s.pathRecoveries == 1 }
        try await bothHearMore()

        await caller.useMigrationPolicyForTesting(.init(quietMilliseconds: 400, pathMilliseconds: 100, probeMilliseconds: 200,
                                                         backoffMilliseconds: 300))
        await caller.silenceSocketForTesting()
        try await waitUntil { let s = try await caller.snapshot(); return s.socketSwaps == 2 && s.pathRecoveries == 2 }
        try await bothHearMore()

        let snapshot = try await caller.snapshot()
        #expect(!snapshot.closed && !snapshot.migratingPath && snapshot.engine.dtlsConnected)
        #expect(snapshot.pathEvents.contains { $0.contains("quiet: no packets for") })
        #expect(snapshot.pathEvents.filter { $0.contains("peer confirmed the path") }.count == 2)
        #expect(!snapshot.pathEvents.contains { $0.contains("previous port taken") })
        #expect(try await callee.snapshot().socketSwaps == 0)
        #expect(failures.withLock { $0.isEmpty })
        await caller.close(); await callee.close()
    } catch { await caller.close(); await callee.close(); throw error }
}
#endif
