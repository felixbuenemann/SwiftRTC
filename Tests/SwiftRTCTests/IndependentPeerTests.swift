#if os(macOS)
import CoreMedia
import CoreVideo
import Darwin
import Foundation
import Testing
import Synchronization
@testable import SwiftRTC

/// Requires the loopback-only Tests/Fixtures/RTCInteropPeer. No credentials or live service.
@Test(.enabled(if: ProcessInfo.processInfo.environment["TEAMZ_RTC_INTEROP"] == "1"))
func fullICE_DTLS_AES256_Opus_H264_NACK_PLI_AndFragmentedSCTPInteroperateWithStr0m() async throws {
    let dialBeforeAudio = ProcessInfo.processInfo.environment["TEAMZ_PEER_TELEPHONE_EVENT_RATE"] == "8000"
    let synthetic = try H264AccessUnit(nalUnits: [Data([0x65]) + Data(repeating: 0x42, count: 5000)], timestamp: 0)
    let source = synthetic
    let expectedNALs = source.nalUnits.filter { ![9,12].contains($0[0] & 31) }
    let session = try NativeRTCSession(configuration: .init(dataChannelEnabled: true))
    var request = URLRequest(url: URL(string: "http://127.0.0.1:18775/session")!)
    request.httpMethod = "POST"; request.httpBody = Data(try session.makeOffer().utf8); request.timeoutInterval = 3
    request.setValue("application/sdp", forHTTPHeaderField: "Content-Type")
    let (answer, response) = try await URLSession.shared.data(for: request)
    #expect((response as? HTTPURLResponse)?.statusCode == 200)
    let sdp = String(decoding: answer, as: UTF8.self)
    #expect(try !RTCSDP(answer: sdp).iceLite)
    let dtmf = try #require(try RTCSDP(answer: sdp).sendTelephoneEvents.first)
    #expect(dtmf.samplesPerMillisecond == (dialBeforeAudio ? 8 : 48))
    let candidate = try #require(try session.applyAnswer(sdp).first)
    guard candidate.host == "127.0.0.1" else { throw SwiftRTCError("Interop fixture must be loopback-only.") }
    let fd = Darwin.socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
    guard fd >= 0 else { throw SwiftRTCError("Could not create local test socket.") }
    defer { Darwin.close(fd) }
    var address = sockaddr_in(); address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
    address.sin_family = sa_family_t(AF_INET); address.sin_port = candidate.port.bigEndian; address.sin_addr.s_addr = inet_addr("127.0.0.1")
    let result = withUnsafePointer(to: &address) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
        Darwin.connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
    } }
    guard result == 0 else { throw SwiftRTCError("Could not connect local test socket.") }
    var timeout = timeval(tv_sec: 0, tv_usec: 10000)
    _ = setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))
    let start = DispatchTime.now().uptimeNanoseconds
    func now() -> UInt64 { (DispatchTime.now().uptimeNanoseconds - start) / 1_000_000 }
    var ready = false, channelReady = false, started = false, closed = false, closeSent = false
    var dialed = false
    var tones: [Int: [Int]] = [:]
    var toneHeaders: [UInt32: [Bool]] = [:]
    var audioEcho = false, videoEcho = false, pli = false, repaired = false
    var audioSent = 0, videoSent = 0
    var packetsPerTimestamp: [UInt32: Int] = [:]
    var nextAudio: UInt64 = 0, nextVideo: UInt64 = 0
    var dropped: Data?
    let opus = Data([0xf8,0xff,0xfe])
    var receiveBuffer = [UInt8](repeating: 0, count: 2048)
    try session.addRoute(id: 0, remoteAddress: Data([127,0,0,1]), port: candidate.port, now: 0)
    while now() < 8000 && !closed {
        let time = now(); try session.tick(now: time)
        if ready, time >= nextAudio, audioSent < 30, !dialBeforeAudio || tones[11]?.count == 5 {
            try session.sendOpus(opus, timestamp: UInt64(audioSent * 960), now: time)
            audioSent += 1; nextAudio = time + 20
        }
        if ready, time >= nextVideo, videoSent < 12 {
            try session.sendH264(H264AccessUnit(nalUnits: source.nalUnits, timestamp: UInt32(videoSent * 3000)), now: time)
            videoSent += 1; nextVideo = time + 33
        }
        if started, dialBeforeAudio || audioSent == 30, !dialed {
            #expect(session.canSendTelephoneEvent)
            #expect(throws: SwiftRTCError.self) {
                try session.sendTelephoneDigits(Array("9Z"), now: time, isCurrent: { true })
            }
            let cancelled = Mutex(false)
            try session.sendTelephoneDigits(Array("92"), now: time, isCurrent: { !cancelled.withLock { $0 } })
            cancelled.withLock { $0 = true }
            try session.sendTelephoneDigits(Array("5#"), now: time, isCurrent: { true })
            dialed = true
        }
        if started && audioEcho && videoEcho && repaired && pli && tones[11]?.count == 5 && !closeSent {
            let text = try JSONSerialization.data(withJSONObject: ["type":"session.close", "padding":String(repeating: "x", count: 18000)])
            try session.sendText(text, now: time); closeSent = true
        }
        for event in session.takeEvents() {
            switch event {
            case .datagram(_, let data):
                #expect(data.count <= 1450)
                if data.count >= 12, data[0] & 0xc0 == 0x80, data[1] & 127 == dtmf.payloadType {
                    let timestamp = data[4..<8].reduce(UInt32(0)) { ($0 << 8) | UInt32($1) }
                    toneHeaders[timestamp, default: []].append(data[1] & 0x80 != 0)
                }
                if data.count >= 12, data[0] & 0xc0 == 0x80, data[1] & 127 == 107 {
                    let timestamp = data[4..<8].reduce(UInt32(0)) { ($0 << 8) | UInt32($1) }
                    packetsPerTimestamp[timestamp, default: 0] += 1
                    if timestamp == 6000, packetsPerTimestamp[timestamp] == 2, dropped == nil { dropped = data; continue }
                    if data == dropped { repaired = true }
                }
                let sent = data.withUnsafeBytes { Darwin.send(fd, $0.baseAddress, $0.count, 0) }
                #expect(sent == data.count)
            case .connected: ready = true
            case .channelReady: channelReady = true
            case .channelUnavailable: Issue.record("The independent peer's data channel became unavailable")
            case .text(let data):
                let object = try JSONSerialization.jsonObject(with: data) as? [String: Any]
                if object?["type"] as? String == "session.started" { started = true }
                if object?["type"] as? String == "session.closed" { closed = true }
                if object?["type"] as? String == "test.telephone-event",
                   let digit = object?["digit"] as? Int, let duration = object?["durationMs"] as? Int,
                   let ended = object?["end"] as? Bool {
                    tones[digit, default: []].append(ended ? -duration : duration)
                }
            case .opus(let payload, _): if payload == opus { audioEcho = true }
            case .h264(let unit, _, let mid, _, _):
                #expect(mid == "1")
                if unit.nalUnits == expectedNALs {
                    videoEcho = true
                }
            case .keyFrameRequested: pli = true
            case .screenShareKeyFrameRequested: break
            case .opusGap, .opusPacket, .opusLost, .opusRemoteLoss, .audioContributors, .binary, .remoteAudioEnded, .remoteVideoEnded: break
            }
        }
        let count = Darwin.recv(fd, &receiveBuffer, receiveBuffer.count, 0)
        if count > 0 { try session.receive(Data(receiveBuffer.prefix(count)), route: 0, now: now()) }
    }
    #expect(ready && session.selectedRoute == 0, "\(session.diagnosticState)")
    #expect(session.negotiatedSRTPKeyBits == 256)
    #expect(channelReady && started, "Independent ordered DCEP channel")
    #expect(audioEcho && videoEcho, "Independent Opus and H.264 packetization/encryption/reassembly")
    #expect(dropped != nil && repaired, "Independent authenticated NACK recovers identical protected H.264 bytes")
    #expect(pli, "Independent authenticated PLI reaches the encoder callback")
    #expect(tones == [5: [50, 100, -150, -150, -150], 11: [50, 100, -150, -150, -150]],
            "The peer decoded both scheduled tones and three final reports without continuing Opus capture")
    #expect(toneHeaders.count == 2 && toneHeaders.values.allSatisfy { $0 == [true, false, false, false, false] })
    #expect(closed, "Independent fragmented 18 KB SCTP message and reply")
}
#endif
