import CryptoKit
import Foundation
import Testing
@testable import SwiftRTC

private func bytes(_ value: String) -> Data {
    let clean = value.filter { !$0.isWhitespace }
    return Data(stride(from: 0, to: clean.count, by: 2).map { offset in
        let first = clean.index(clean.startIndex, offsetBy: offset)
        return UInt8(clean[first..<clean.index(first, offsetBy: 2)], radix: 16)!
    })
}

@Test func aes256SRTPMatchesIndependentRFC7714Section1621Vector() throws {
    let key = Data(0..<32), salt = bytes("517569642070726f2071756f")
    let plain = bytes("47616c6c696120657374206f6d6e69732064697669736120696e207061727465732074726573")
    let encrypted = bytes("8040f17b8041f8d35501a0b232b1de78a822fe12ef9f78fa332e33aab18012389a58e2f3b50b2a0276ffae0f1ba63799b87b7aa3db36dfffd6b0f9bb7878d7a76c13")
    let sender = try RTCSRTP(sessionKey: key, sessionSalt: salt), receiver = try RTCSRTP(sessionKey: key, sessionSalt: salt)
    #expect(try sender.protectAudio(payload: plain, payloadType: 64, ssrc: 0x5501a0b2, timestamp: 0x8041f8d3, index: 0xf17b) == encrypted)
    let slice = (Data([0x00, 0x01]) + encrypted).dropFirst(2)
    #expect(slice.startIndex != 0)
    #expect(try receiver.unprotectAudio(slice)?.payload == plain)
    #expect(try receiver.unprotectAudio(encrypted) == nil)
}

@Test func videoMarkerMIDAndMultipleSSRCsAreAuthenticatedIndependently() throws {
    let sender = try RTCSRTP(masterKey: Data(0..<32), masterSalt: Data(repeating: 2, count: 12))
    let receiver = try RTCSRTP(masterKey: Data(0..<32), masterSalt: Data(repeating: 2, count: 12))
    let packet = try sender.protectAudio(payload: Data([0x65,1,2]), payloadType: 107, ssrc: 1, timestamp: 0xffff_fff0,
        index: 65535, marker: true, extensions: RTCSRTP.HeaderExtensions([1: Data("video1".utf8)]))
    var tampered = packet; tampered[17] ^= 1
    #expect(try receiver.unprotectAudio(tampered) == nil)
    let restored = try #require(try receiver.unprotectAudio(packet))
    #expect(restored.marker && restored.extensions[1] == Data("video1".utf8) && restored.timestamp == 0xffff_fff0)
    for ssrc: UInt32 in [1,2,3,4,5,6,7,8,9,10] {
        let next = try sender.protectAudio(payload: Data([0x65]), payloadType: 107, ssrc: ssrc, timestamp: 2984,
            index: ssrc == 1 ? 65536 : 1, marker: true)
        #expect(try receiver.unprotectAudio(next)?.ssrc == ssrc)
    }
    let pli = bytes("81ce00020000000100000002")
    let encryptedPLI = try sender.protectControl(pli)
    #expect(try receiver.unprotectControl(encryptedPLI) == pli)
    #expect(try receiver.unprotectControl(encryptedPLI) == nil)
}

@Test func truncatedAndRandomSRTPNeverBypassesAuthentication() throws {
    let receiver = try RTCSRTP(masterKey: Data(repeating: 4, count: 32), masterSalt: Data(repeating: 5, count: 12))
    let sender = try RTCSRTP(masterKey: Data(repeating: 4, count: 32), masterSalt: Data(repeating: 5, count: 12))
    let packet = try sender.protectAudio(payload: Data(repeating: 7, count: 100), payloadType: 107, ssrc: 42, timestamp: 123, index: 8, marker: true, extensions: RTCSRTP.HeaderExtensions([1: Data([1,2,3])]))
    for count in 0..<packet.count { #expect((try? receiver.unprotectAudio(Data(packet.prefix(count)))) == nil) }
    for index in 0..<packet.count {
        var mutated = packet; mutated[index] ^= 0x20
        #expect((try? receiver.unprotectAudio(mutated)) == nil)
    }
    #expect(try receiver.unprotectAudio(packet)?.ssrc == 42)
}

@Test func replayWindowAllowsVideoRepairsBehindLargeKeyframeBursts() throws {
    let sender = try RTCSRTP(masterKey: Data(0..<32), masterSalt: Data(repeating: 2, count: 12))
    let receiver = try RTCSRTP(masterKey: Data(0..<32), masterSalt: Data(repeating: 2, count: 12))
    var missing: Data?
    for sequence: UInt64 in 1...300 {
        let encrypted = try sender.protectAudio(payload: Data([0x65,1]), payloadType: 107, ssrc: 42, timestamp: 0, index: sequence)
        if sequence == 2 { missing = encrypted } else { #expect(try receiver.unprotectAudio(encrypted) != nil) }
    }
    #expect(try receiver.unprotectAudio(try #require(missing))?.sequence == 2)
    #expect(try receiver.unprotectAudio(try #require(missing)) == nil)
}

@Test func extendedReplayBitmapMatchesIndependentSetAcrossWordBoundaries() {
    var replay = RTCReplayWindow(capacity: 1024)
    var committed: Set<UInt64> = []
    for index: UInt64 in [0,1,63,64,65,128,500,499,62,1023,1024,2,1000,2048,2047,1024,1025,4096] {
        let highest = committed.max()
        let expected = !committed.contains(index) && (highest.map { index > $0 || $0 - index < 1024 } ?? true)
        #expect(replay.accepts(index) == expected)
        if expected { replay.commit(index); committed.insert(index) }
        for probe in (index > 70 ? index - 70 : 0)...index {
            let maximum = committed.max()!
            #expect(replay.accepts(probe) == (!committed.contains(probe) && (probe > maximum || maximum - probe < 1024)))
        }
    }
}
