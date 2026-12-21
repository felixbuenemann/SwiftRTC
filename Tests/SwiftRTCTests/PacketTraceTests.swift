import Foundation
import Testing
@testable import SwiftRTC

@Test func packetTraceClassifiesProtocolsWithoutCarryingValues() throws {
    let transaction = Data(repeating: 0xab, count: 12)
    var request = Data([0,1,0,0,0x21,0x12,0xa4,0x42]); request.append(transaction)
    #expect(SwiftRTCEngine.packetClass(request) == "S1")
    var response = request; response[0] = 1; response[1] = 1
    #expect(SwiftRTCEngine.packetClass(response) == "S101")
    let conflict = try RTCSTUN.encode(type: 0x0111, transaction: transaction,
        attributes: [.init(0x0009, Data([0,0,4,87]) + Data("Role Conflict".utf8))], password: "secret-password")
    #expect(SwiftRTCEngine.packetClass(conflict) == "S111e487")

    #expect(SwiftRTCEngine.packetClass(Data([22,0xfe,0xff,0,0,0,0,0,0,0,0,0,4,1,0,0,0])) == "D22h1")
    #expect(SwiftRTCEngine.packetClass(Data([21,0xfe,0xfd,0,0,0,0,0,0,0,1,0,2,2,40])) == "D21a2.40")
    #expect(SwiftRTCEngine.packetClass(Data([23,0xfe,0xfd,0,1,0,0,0,0,0,1,0,2,0x99,0x98])) == "D23x")
    #expect(SwiftRTCEngine.packetClass(Data([0x80,111,0,1,0,0,0,0,1,2,3,4,0xde,0xad])) == "R111")
    #expect(SwiftRTCEngine.packetClass(Data([0x40,1,2,3])) == "X64")
    #expect(SwiftRTCEngine.packetClass(Data()) == "empty")
}

@Test func packetTraceTellsPlaintextRTCPFromEncryptedAndRedactsUnknownByeReasons() {
    let report: [UInt8] = [0x80,201,0,1, 1,2,3,4]
    func bye(_ reason: [UInt8]) -> [UInt8] {
        var body: [UInt8] = [5,6,7,8, UInt8(reason.count)] + reason
        while body.count % 4 != 0 { body.append(0) }
        return [0x81,203,0,UInt8(body.count / 4)] + body
    }
    let plain = Data(report + bye(Array("Session terminated".utf8)))
    #expect(SwiftRTCEngine.packetClass(plain) == "R201[201c0,203c1,reason<Session terminated>]left0")
    // Character filtering alone could still leak addresses, tokens or identities.
    for reason in ["id=42@host\u{1}/x", "203.0.113.42", "SecretToken1234", "Session terminated by private-user"] {
        let odd = Data(report + bye(Array(reason.utf8)))
        #expect(SwiftRTCEngine.packetClass(odd) == "R201[201c0,203c1,reason<redacted>]left0")
    }
    // An encrypted body after the first header does not walk as RTCP.
    let encrypted = Data(report + [0x17,0x99,0x42,0x10,0xfe,0xdc,0xba,0x98,0x76,0x54,0x32,0x10,0x80,0,0,1,1,2,3,4,5,6,7,8,9,10])
    #expect(SwiftRTCEngine.packetClass(encrypted) == "R201[201c0]left26")
}
