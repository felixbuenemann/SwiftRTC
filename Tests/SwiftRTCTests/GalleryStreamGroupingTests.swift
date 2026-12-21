import Foundation
import Testing
@testable import SwiftRTC

@Test func galleryReservedTracksHaveNoMediaStreamAndDistinctTrackIdentity() throws {
    let offer = try RTCSDP.offer(ufrag: "test", password: "test-password-for-offline-offer", fingerprint: Data(repeating: 17, count: 32),
        ssrc: 100, videoSSRC: 200, dataChannelEnabled: false, additionalReceiveVideoSections: 9,
        extraSendVideoSSRCs: [300, 400, 500, 600, 700], receiveOnlySharingVideo: true, sharingSenderSSRC: 800)
    func msid(_ mid: Int) -> [String] {
        let section = offer.components(separatedBy: "m=").first { $0.contains("a=mid:\(mid)\r\n") }
        let line = section?.components(separatedBy: "\r\n").first { $0.hasPrefix("a=msid:") }
        return line.map { $0.dropFirst(7).split(separator: " ").map(String.init) } ?? []
    }
    let audio = msid(0), camera = msid(1)
    #expect(audio.count == 2 && camera.count == 2)
    #expect(audio.first != camera.first)
    let reserved = ([2, 3, 4, 5, 6, 11]).map(msid)
    #expect(reserved.allSatisfy { $0.count == 2 && $0.first == "-" })
    #expect(Set(reserved.compactMap(\.last)).count == 6)
    #expect(([7, 8, 9, 10]).allSatisfy { msid($0).isEmpty })
}
