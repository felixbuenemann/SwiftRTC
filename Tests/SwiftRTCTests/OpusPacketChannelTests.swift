import Foundation
import Testing
@testable import SwiftRTC

@Test func incomingOpusChannelCountsKeepMonoStereoAndInvalidSeparate() throws {
    var counters = RTCOpusPacketChannels()
    counters.observe(Data([0xf8,0xff,0xfe]))
    counters.observe(Data([0xfc,0xff,0xfe]))
    counters.observe(Data([0xff]))
    counters.observe(Data())
    #expect(counters.mono == 1 && counters.stereo == 1 && counters.invalid == 2)
    // A RED carrier's current mono payload counts once; its previous stereo copy
    // is recovery data and must not inflate the observed primary packet format.
    let wire = try #require(OpusRED.encode(primary: Data([0xf8,0xff,0xfe]), previous: Data([0xfc,0xff,0xfe]), offset: 960, opusPT: 111, budget: 100))
    let red = try #require(OpusRED.decode(wire, opusPT: 111))
    counters.observe(red.primary)
    #expect(counters.mono == 2 && counters.stereo == 1 && counters.invalid == 2)
}

@Test func newRTCSnapshotStartsWithNoObservedIncomingOpusFormat() throws {
    let snapshot = try NativeRTCSession(configuration: .init(videoEnabled: false, dataChannelEnabled: false)).diagnostics
    #expect(snapshot.incomingOpusMonoPackets == 0 && snapshot.incomingOpusStereoPackets == 0 && snapshot.incomingOpusInvalidPackets == 0)
}
