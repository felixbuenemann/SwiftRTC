import Foundation
import Testing
@testable import SwiftRTC

private func packet(_ sequence: UInt64, timestamp: UInt32 = 1, payload: Data = Data([0x65, 1]), marker: Bool = false) -> RTCSRTP.Audio {
    .init(payload: payload, timestamp: timestamp, sequence: sequence, ssrc: 9, payloadType: 107, marker: marker)
}
@Test func receiverRecoveryCountersSeparateLossAndMalformedAssemblies() {
    let lost = RTCH264Receiver(ssrc: 9, nack: true, pli: true, ordinal: 7)
    lost.push(packet(1, payload: Data([0x7c, 0x85, 1])), now: 0)
    lost.push(packet(3, payload: Data([0x7c, 0x45, 3]), marker: true), now: 1)
    #expect(lost.takeNacks(now: 11) == [2])
    _ = lost.takeReady(now: 100)
    #expect(lost.recovery.timeout == 1 && lost.recovery.gapPackets == 1 && lost.recovery.nacks == 1)
    lost.push(packet(4, timestamp: 2, marker: true), now: 101)
    _ = lost.takeReady(now: 121)
    #expect(lost.recovery.idr == 1)
    lost.recordPLI(); lost.recordRTX()
    #expect(lost.recovery.plis == 1 && lost.recovery.rtx == 1 && lost.ordinal == 7)
    let malformed = RTCH264Receiver(ssrc: 9, nack: true, pli: true)
    malformed.push(packet(1, payload: Data()), now: 0)
    malformed.push(packet(2, payload: Data([0x7c, 0x45, 1]), marker: true), now: 1)
    _ = malformed.takeReady(now: 21)
    #expect(malformed.recovery.invalidPayload == 1 && malformed.recovery.reassembly == 1)
}
@Test func receiverRecoveryCountersSeparateBoundsAndMarkerConflicts() {
    let limited = RTCH264Receiver(ssrc: 9, nack: true, pli: true)
    for i in 0..<5 { limited.push(packet(UInt64(i), timestamp: UInt32(i)), now: UInt64(i)) }
    #expect(limited.recovery.frameLimit == 1)
    let reset = RTCH264Receiver(ssrc: 9, nack: true, pli: true)
    reset.push(packet(1), now: 0); reset.push(packet(600, timestamp: 2), now: 1)
    #expect(reset.recovery.sequenceReset == 1 && reset.recovery.largeSequenceJumps == 1)
    let marker = RTCH264Receiver(ssrc: 9, nack: true, pli: true)
    marker.push(packet(1, marker: true), now: 0); marker.push(packet(2, marker: true), now: 1)
    #expect(marker.recovery.marker == 1)
    let bounded = RTCH264Receiver(ssrc: 9, nack: true, pli: true)
    for i in 0..<1025 { bounded.push(packet(UInt64(i)), now: UInt64(i)) }
    #expect(bounded.recovery.packetLimit == 1)
}
