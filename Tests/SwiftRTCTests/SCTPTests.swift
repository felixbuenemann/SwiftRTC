import Foundation
import Testing
@testable import SwiftRTC

/// An independent wire peer for the deliberately single-channel association.
/// Peer chunks are built directly, rather than by another RTCSCTP instance.
private struct SCTPPeer {
    let association: RTCSCTP
    let localTag: UInt32
    init(window: UInt32 = 65536, label: String = "events") throws {
        association = try RTCSCTP(remotePort: 5000, channelLabel: label)
        try association.start(now: 0)
        let initial = try #require(association.takeOutput().first)
        var reader = RTCReader(Data(initial.dropFirst(16)))
        localTag = try reader.u32()
        var ack = Data(); ack.rtc32(77); ack.rtc32(window); ack.rtc16(1); ack.rtc16(1); ack.rtc32(42)
        ack.rtc16(7); ack.rtc16(5); ack.append(1)
        try association.receive(packet(type: 2, body: ack), now: 10)
        _ = association.takeOutput()
        try association.receive(packet(type: 11, body: Data()), now: 20)
    }
    func packet(type: UInt8, flags: UInt8 = 0, body: Data) -> Data {
        var result = Data(); result.rtc16(5000); result.rtc16(5000); result.rtc32(localTag); result.rtc32(0)
        result.append(contentsOf: [type, flags]); result.rtc16(UInt16(body.count + 4)); result.append(body)
        while result.count % 4 != 0 { result.append(0) }
        let crc = RTCCRC.checksum(result, castagnoli: true)
        for index in 0..<4 { result[8 + index] = UInt8(truncatingIfNeeded: crc >> (index * 8)) }
        return result
    }
    func data(_ payload: Data, tsn: UInt32, sequence: UInt16, ppid: UInt32, flags: UInt8 = 3) -> Data {
        var body = Data(); body.rtc32(tsn); body.rtc16(0); body.rtc16(sequence); body.rtc32(ppid); body.append(payload)
        return packet(type: 0, flags: flags, body: body)
    }
}

@Test func dcepUsesOrderedDeliveryAndAcceptsCanonicalAndObservedPaddedACKs() throws {
    for acknowledgment in [Data([2]), Data([2,0,0,0])] {
        let peer = try SCTPPeer()
        let ownOpen = try #require(peer.association.takeOutput().first { $0.count > 16 && $0[12] == 0 })
        #expect(ownOpen[13] & 4 == 0, "DCEP OPEN must use ordered SCTP DATA")
        try peer.association.receive(peer.data(acknowledgment, tsn: 42, sequence: 0, ppid: 50), now: 30)
        #expect(peer.association.channelReady)
        let started = Data("{\"type\":\"session.started\"}".utf8)
        try peer.association.receive(peer.data(started, tsn: 43, sequence: 1, ppid: 51), now: 40)
        #expect(peer.association.takeMessages() == [.text(started)])
        // An exact retransmission is acknowledged, not delivered twice.
        try peer.association.receive(peer.data(started, tsn: 43, sequence: 1, ppid: 51), now: 50)
        #expect(peer.association.takeMessages().isEmpty)
    }
}

@Test func dcepRejectsMalformedAcknowledgmentsAndUnexpectedChannelOpen() throws {
    for payload in [Data([2,1,0,0]), Data([2,0]), Data([2,0,0,0,0]), Data([3,0,0,0])] {
        let peer = try SCTPPeer()
        #expect(throws: SwiftRTCError.self) {
            try peer.association.receive(peer.data(payload, tsn: 42, sequence: 0, ppid: 50), now: 30)
        }
        #expect(!peer.association.channelReady)
    }
}

@Test func maximumUnsignedSCTPWindowIsClampedBeforeNativeIntConversion() throws {
    let peer = try SCTPPeer(window: .max)
    let ownOpen = try #require(peer.association.takeOutput().first { $0.count > 16 && $0[12] == 0 })
    var source = RTCReader(Data(ownOpen.dropFirst(16))); let tsn = try source.u32()
    var sack = Data(); sack.rtc32(tsn); sack.rtc32(.max); sack.rtc16(0); sack.rtc16(0)
    try peer.association.receive(peer.packet(type: 3, body: sack), now: 30)
    try peer.association.receive(peer.data(Data([2]), tsn: 42, sequence: 0, ppid: 50), now: 31)
    #expect(peer.association.channelReady)
    try peer.association.sendJSON(Data(repeating: 0x20, count: 65536), now: 32)
    #expect(!peer.association.takeOutput().isEmpty)
}

@Test func binaryWireMessagesPreserveKindAcrossFragmentsAndEmptyMessages() throws {
    let peer = try SCTPPeer()
    _ = peer.association.takeOutput()
    try peer.association.receive(peer.data(Data([2]), tsn: 42, sequence: 0, ppid: 50), now: 30)
    let bytes = Data([0xff, 0xfe, 0x00, 0x80])
    try peer.association.receive(peer.data(bytes.prefix(2), tsn: 43, sequence: 1, ppid: 53, flags: 2), now: 31)
    #expect(peer.association.takeMessages().isEmpty)
    try peer.association.receive(peer.data(bytes.suffix(2), tsn: 44, sequence: 1, ppid: 53, flags: 1), now: 32)
    try peer.association.receive(peer.data(Data([0]), tsn: 45, sequence: 2, ppid: 57), now: 33)
    try peer.association.receive(peer.data(Data("hi".utf8), tsn: 46, sequence: 3, ppid: 51), now: 34)
    #expect(peer.association.takeMessages() == [.binary(bytes), .binary(Data()), .text(Data("hi".utf8))])
}

@Test func binarySendingUsesRegisteredPPIDsAndBoundedQueue() throws {
    let peer = try SCTPPeer()
    _ = peer.association.takeOutput()
    try peer.association.receive(peer.data(Data([2]), tsn: 42, sequence: 0, ppid: 50), now: 30)
    _ = peer.association.takeOutput()
    try peer.association.sendBinary(Data(), now: 31)
    let empty = try #require(peer.association.takeOutput().first { $0.count >= 29 && $0[12] == 0 })
    #expect(Array(empty[24..<28]) == [0,0,0,57])
    #expect(empty[28] == 0)
    try peer.association.sendBinary(Data([0xff,0xfe]), now: 32)
    let binary = try #require(peer.association.takeOutput().first { $0.count >= 30 && $0[12] == 0 })
    #expect(Array(binary[24..<28]) == [0,0,0,53])
    #expect(Array(binary[28..<30]) == [0xff,0xfe])
    #expect(throws: SwiftRTCError.self) { try peer.association.sendBinary(Data(repeating: 7, count: 65537), now: 33) }
    try peer.association.sendBinary(Data(repeating: 7, count: 65536), now: 34)
    #expect(throws: SwiftRTCError.self) { try peer.association.sendBinary(Data(repeating: 7, count: 65536), now: 35) }
}

@Test func binaryFragmentsMustKeepMessageKind() throws {
    let peer = try SCTPPeer()
    _ = peer.association.takeOutput()
    try peer.association.receive(peer.data(Data([2]), tsn: 42, sequence: 0, ppid: 50), now: 30)
    try peer.association.receive(peer.data(Data([0xff]), tsn: 43, sequence: 1, ppid: 53, flags: 2), now: 31)
    #expect(throws: SwiftRTCError.self) {
        try peer.association.receive(peer.data(Data([65]), tsn: 44, sequence: 1, ppid: 51, flags: 1), now: 32)
    }
}

@Test(arguments: ["events", "oai-events", "teamz-events", String(repeating: "l", count: 255)])
func dcepOpenCarriesTheConfiguredLabel(_ label: String) throws {
    let peer = try SCTPPeer(label: label)
    let packet = try #require(peer.association.takeOutput().first { $0.count > 16 && $0[12] == 0 })
    // Common header (12), DATA chunk header with TSN, stream, sequence and PPID (16).
    let open = Data(packet.dropFirst(28))
    var reader = RTCReader(open)
    #expect(try reader.u8() == 3 && reader.u8() == 0, "DATA_CHANNEL_OPEN, reliable ordered")
    _ = try reader.u16(); _ = try reader.u32()
    #expect(Int(try reader.u16()) == label.utf8.count)
    #expect(try reader.u16() == 0, "no protocol")
    #expect(try reader.take(label.utf8.count) == Data(label.utf8))
}
