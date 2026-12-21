import Darwin
import Foundation
import Testing
@testable import SwiftRTC

// Opt in with TEAMZ_RTC_BENCH=1. These process-CPU timings measure this
// packet roundtrip only; they are not a prediction of whole-call CPU savings.
@Test(.enabled(if: ProcessInfo.processInfo.environment["TEAMZ_RTC_BENCH"] == "1"))
func srtpPacketRoundtripBenchmark() throws {
    let payload = Data(repeating: 0x42, count: 960)
    let key = Data(repeating: 0x17, count: 16)
    let salt = Data(repeating: 0x29, count: 12)
    func cpuNanos() -> UInt64 {
        var t = timespec(); clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &t)
        return UInt64(t.tv_sec) * 1_000_000_000 + UInt64(t.tv_nsec)
    }
    for round in 0..<6 {
        let sender = try RTCSRTP(sessionKey: key, sessionSalt: salt)
        let receiver = try RTCSRTP(sessionKey: key, sessionSalt: salt)
        let start = cpuNanos()
        for index in 0..<20_000 {
            let packet = try sender.protectAudio(payload: payload, payloadType: 96, ssrc: 42, timestamp: UInt32(index), index: UInt64(index))
            guard let opened = try receiver.unprotectAudio(packet), opened.payload == payload else {
                Issue.record("SRTP roundtrip failed"); return
            }
        }
        print("SRTP_BENCH round=\(round) cpu_ns_per_roundtrip=\((cpuNanos() - start) / 20_000)")
    }
}
