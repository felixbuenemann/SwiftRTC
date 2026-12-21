#if canImport(Network) && !os(watchOS)
import Foundation
import Testing
@testable import SwiftRTC

private struct ServerInteropTimeout: Error {}

/// Local str0m fixture only. The wire-only passive offer forces its SDP answerer
/// into the active role; the native production offer remains actpass.
@Test(.enabled(if: ProcessInfo.processInfo.environment["TEAMZ_RTC_DTLS_SERVER_INTEROP"] == "1"))
func serverDTLSInteroperatesWithIndependentActivePeer() async throws {
    let transport = try AppleRTCTransport(configuration: .init(videoEnabled: true, dataChannelEnabled: false))
    do {
        var request = URLRequest(url: URL(string: "http://127.0.0.1:18775/session")!)
        request.httpMethod = "POST"; request.timeoutInterval = 3
        let offer = try await transport.makeOffer()
        #expect(offer.contains("a=setup:actpass"))
        request.httpBody = Data(offer.replacingOccurrences(of: "a=setup:actpass", with: "a=setup:passive").utf8)
        request.setValue("application/sdp", forHTTPHeaderField: "Content-Type")
        let (answer, response) = try await URLSession.shared.data(for: request)
        #expect((response as? HTTPURLResponse)?.statusCode == 200)
        let sdp = String(decoding: answer, as: UTF8.self)
        #expect(try RTCSDP(answer: sdp, dataChannelOffered: false).setup == "active")
        try await transport.applyAnswer(sdp)
        try await withThrowingTaskGroup(of: Void.self) { group in
            group.addTask {
                var connected = false, audio = false, video = false
                var sender: Task<Void, Never>?
                defer { sender?.cancel() }
                for await event in transport.events {
                    switch event {
                    case .rtc(.connected):
                        connected = true
                        sender = Task {
                            for frame in 0..<100 {
                                if Task.isCancelled { return }
                                try? await transport.sendOpus(Data([0xf8,0xff,0xfe]), timestamp: UInt64(frame * 960))
                                if let unit = try? H264AccessUnit(nalUnits: [Data([0x65]) + Data(repeating: 0x42, count: 5000)], timestamp: UInt32(frame * 3000)) {
                                    try? await transport.sendH264(unit)
                                }
                                try? await Task.sleep(for: .milliseconds(33))
                            }
                        }
                    case .rtc(.opus(let payload, _)): audio = payload == Data([0xf8,0xff,0xfe])
                    case .rtc(.h264(let unit, _, _, _, _)): video = !unit.nalUnits.isEmpty
                    case .failed(let message): Issue.record("Transport failed: \(message)"); throw ServerInteropTimeout()
                    case .rtc(.channelReady): Issue.record("Unexpected SCTP channel")
                    default: break
                    }
                    if connected && audio && video { return }
                }
                throw ServerInteropTimeout()
            }
            group.addTask { try await Task.sleep(for: .seconds(10)); throw ServerInteropTimeout() }
            try await group.next(); group.cancelAll()
        }
        let result = try await transport.snapshot()
        #expect(result.engine.dtlsConnected && result.negotiatedSRTPKeyBits != nil)
        #expect(!result.engine.dataChannelReady)
        await transport.close()
    } catch { await transport.close(); throw error }
}
#endif
