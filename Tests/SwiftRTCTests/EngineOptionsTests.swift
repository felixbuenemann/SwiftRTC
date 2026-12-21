import Foundation
import Testing
@testable import SwiftRTC

@Test func endpointNameAppearsInTheOfferAsSessionNameAndLowercasedCNAME() throws {
    let offer = try SwiftRTCEngine(videoEnabled: true, name: "MyApp").makeOffer()
    let lines = offer.components(separatedBy: "\r\n")
    #expect(lines.contains("s=MyApp"))
    #expect(lines.contains("a=msid-semantic: WMS myapp"))
    #expect(lines.filter { $0.hasSuffix(" cname:myapp") }.count == 2)
    #expect(lines.contains("a=msid:myapp microphone") && lines.contains("a=msid:myapp camera"))
}

@Test func defaultEndpointNameIsSwiftRTC() throws {
    let offer = try SwiftRTCEngine().makeOffer()
    #expect(offer.contains("\r\ns=SwiftRTC\r\n") && offer.contains(" cname:swiftrtc\r\n"))
    #expect(!offer.contains("m=video"))
}

@Test func endpointNameIsTheCertificateCommonName() throws {
    let identity = try RTCIdentity(name: "Example-1")
    // The UTF8String node of the subject's common name.
    let commonName = Data([0x0c, 9]) + Data("Example-1".utf8)
    #expect(identity.certificate.range(of: commonName) != nil)
}

@Test(arguments: ["", "has space", "ümlaut", String(repeating: "x", count: 33), "a:b"])
func invalidEndpointNamesAreRejected(_ name: String) {
    #expect(throws: SwiftRTCError.self) { try SwiftRTCEngine(name: name) }
}

@Test func sourceDescriptionKeepsTheWireFormatOfAnEightByteName() {
    let packet = SwiftRTCEngine.sourceDescription(source: 0x0102_0304, cname: "watchgpt")
    #expect(packet == Data([0x81, 202, 0, 4, 1, 2, 3, 4, 1, 8]) + Data("watchgpt".utf8) + Data([0, 0]))
}

@Test func sourceDescriptionKeepsTheWireFormatOfAFiveByteName() {
    let packet = SwiftRTCEngine.sourceDescription(source: 0x0102_0304, cname: "teamz")
    #expect(packet == Data([0x81, 202, 0, 3, 1, 2, 3, 4, 1, 5]) + Data("teamz".utf8) + Data([0]))
}

@Test func sourceDescriptionIsPaddedToWholeWordsWithATerminatingZero() throws {
    for length in 1...32 {
        let name = String(repeating: "n", count: length)
        let packet = SwiftRTCEngine.sourceDescription(source: 7, cname: name)
        var reader = RTCReader(packet)
        #expect(try reader.u8() == 0x81 && reader.u8() == 202)
        #expect(Int(try reader.u16()) * 4 + 4 == packet.count)
        #expect(packet.count % 4 == 0)
        // SSRC, item type and length, the name, then one to four zero octets.
        let padding = packet.count - 8 - 2 - length
        #expect((1...4).contains(padding))
        #expect(packet.suffix(padding).allSatisfy { $0 == 0 })
        #expect(packet[packet.startIndex + 9] == UInt8(length))
    }
}

@Test func emptyOrOversizedDataChannelLabelsAreRejected() {
    #expect(throws: SwiftRTCError.self) { try SwiftRTCEngine(channelLabel: "") }
    #expect(throws: SwiftRTCError.self) { try SwiftRTCEngine(channelLabel: String(repeating: "x", count: 256)) }
}
