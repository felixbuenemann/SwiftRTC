import Network
import Testing
@testable import SwiftRTC

@Test func transientUDPFailuresGetOneBoundedRecoveryWindow() {
    var recovery = RTCUDPRecovery()
    #expect(recovery.begin(now: 100) == 6100)
    #expect(recovery.begin(now: 6000) == 6100)
    #expect(recovery.reserveRestart(now: 100) == 250)
    #expect(recovery.reserveRestart(now: 500) == 1000)
    #expect(recovery.reserveRestart(now: 600) == nil)
    #expect(!recovery.expired(now: 6099))
    #expect(recovery.expired(now: 6100))
    recovery.received()
    #expect(!recovery.expired(now: 100_000))
    #expect(recovery.begin(now: 100_000) == 106_000)
    #expect(recovery.reserveRestart(now: 100_000) == 250)
}

@Test func onlyTransientDatagramErrorsAreRetried() {
    #expect(RTCUDPRecovery.isTemporary(.posix(.EHOSTUNREACH)))
    #expect(RTCUDPRecovery.isTemporary(.posix(.ENETDOWN)))
    #expect(RTCUDPRecovery.isTemporary(.posix(.ENETUNREACH)))
    #expect(RTCUDPRecovery.isTemporary(.posix(.ECONNREFUSED)))
    #expect(!RTCUDPRecovery.isTemporary(.posix(.EACCES)))
    #expect(!RTCUDPRecovery.isTemporary(.tls(-9807)))
}
