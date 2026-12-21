#if canImport(Network) && !os(watchOS)
import Foundation
import Network
import Testing
@testable import SwiftRTC

@Test func appleTransportClosesAndRejectsFurtherCommands() async throws {
    let transport = try AppleRTCTransport()
    let offer = try await transport.makeOffer()
    #expect(offer.contains("a=ice-ufrag:"))
    let snapshot = try await transport.snapshot()
    #expect(snapshot.selectedRoute == nil)
    #expect(snapshot.negotiatedSRTPKeyBits == nil)
    await transport.close()
    let closed = try await transport.snapshot()
    #expect(closed.closed && closed.failure == nil)
    #expect(!closed.engine.answerApplied && !closed.engine.dtlsStarted)
    #expect(await transport.mediaHealth() == nil)
    await transport.close()
    var events = transport.events.makeAsyncIterator()
    if case .closed? = await events.next() {} else { Issue.record("Expected closed event") }
    if case nil = await events.next() {} else { Issue.record("Stream did not finish") }
    do { _ = try await transport.makeOffer(); Issue.record("Closed transport accepted command") }
    catch AppleRTCTransport.TransportError.closed {} 
}

#if DEBUG
@Test func terminalFailureIsStableAcrossConcurrentCommandsAndCleanup() async throws {
    let transport = try AppleRTCTransport()
    await transport.failForTesting(SwiftRTCError("Invalid RTCP packet."))
    await withTaskGroup(of: String.self) { group in
        for _ in 0..<20 {
            group.addTask {
                do { try await transport.sendOpus(Data([0xf8, 0xff, 0xfe]), timestamp: 0); return "unexpected success" }
                catch { return error.localizedDescription }
            }
        }
        for await message in group { #expect(message == "RTC receive failed: Invalid RTCP packet.") }
    }
    await transport.failForTesting(SwiftRTCError("ICE consent expired."))
    await transport.close()
    let snapshot = try await transport.snapshot()
    #expect(snapshot.failure == "RTC receive failed: Invalid RTCP packet.")
}

#endif
@Test func transportFailureDescriptionsNeverExposeDynamicPeerValues() {
    #expect(AppleRTCTransport.failureDescription(stage: "RTC receive failed", error: SwiftRTCError("Truncated transport packet at 123: need 50, have 4.")) == "RTC receive failed (truncatedPacket)")
    #expect(AppleRTCTransport.failureDescription(stage: "RTC receive failed", error: SwiftRTCError("peer-provided sensitive text")) == "RTC receive failed (otherRTC)")
}

@Test func appleTransportStreamCancellationClosesOwner() async throws {
    let transport = try AppleRTCTransport()
    let task = Task {
        for await _ in transport.events {}
    }
    task.cancel()
    await task.value
    do { _ = try await transport.makeOffer(); Issue.record("Cancelled stream left transport open") }
    catch AppleRTCTransport.TransportError.closed {}
    await transport.close()
}

private func waitForSignal(_ semaphore: DispatchSemaphore, seconds: Int) -> Bool {
    semaphore.wait(timeout: .now() + .seconds(seconds)) == .success
}

/// Binds an ephemeral loopback listener only. Opt in where local networking is permitted.
@Test(.enabled(if: ProcessInfo.processInfo.environment["TEAMZ_RTC_NETWORK_TEST"] == "1"))
func appleTransportSendsICEOnReadyLoopbackRoute() async throws {
    let parameters = NWParameters.udp
    parameters.requiredLocalEndpoint = .hostPort(host: "127.0.0.1", port: .any)
    let listener = try NWListener(using: parameters)
    let ready = DispatchSemaphore(value: 0)
    let received = DispatchSemaphore(value: 0)
    let queue = DispatchQueue(label: "teamz.rtc.loopback-test")
    listener.stateUpdateHandler = { state in if case .ready = state { ready.signal() } }
    listener.newConnectionHandler = { connection in
        connection.start(queue: queue)
        connection.receiveMessage { data, _, _, _ in if !(data?.isEmpty ?? true) { received.signal() } }
    }
    listener.start(queue: queue)
    defer { listener.cancel() }
    try #require(waitForSignal(ready, seconds: 3))
    let port = try #require(listener.port?.rawValue)
    let transport = try AppleRTCTransport()
    _ = try await transport.makeOffer()
    let answer = try RTCSDP.offer(ufrag: "remote12", password: String(repeating: "p", count: 24), fingerprint: Data(repeating: 0xaa, count: 32), ssrc: 123, videoSSRC: 456)
        .replacingOccurrences(of: "a=setup:actpass", with: "a=setup:passive") + "a=candidate:1 1 UDP 1234 127.0.0.1 \(port) typ host\r\n"
    try await transport.applyAnswer(answer)
    #expect(waitForSignal(received, seconds: 5))
    let diagnostics = try await transport.snapshot()
    #expect(diagnostics.engine.answerApplied)
    #expect(diagnostics.readyRoutes > 0 && diagnostics.engine.activeICEChecks > 0)
    #expect(diagnostics.datagramsSubmitted > 0)
    #expect(!diagnostics.engine.dtlsStarted && diagnostics.engine.authenticatedSTUNReceived == 0)
    await transport.close()
}
private struct TransportInteropTimeout: Error {}

@Test(.enabled(if: ProcessInfo.processInfo.environment["TEAMZ_RTC_VIDEO_RR"] == "1"))
func appleTransportReceivesIndependentVideoReports() async throws {
    let transport = try AppleRTCTransport(configuration: .init(dataChannelEnabled: false))
    var request = URLRequest(url: URL(string: "http://127.0.0.1:18775/session")!)
    request.httpMethod = "POST"
    request.httpBody = Data(try await transport.makeOffer().utf8)
    request.setValue("application/sdp", forHTTPHeaderField: "Content-Type")
    request.timeoutInterval = 3
    do {
        let (answer, response) = try await URLSession.shared.data(for: request)
        #expect((response as? HTTPURLResponse)?.statusCode == 200)
        try await transport.applyAnswer(String(decoding: answer, as: UTF8.self))
        try await withThrowingTaskGroup(of: Void.self) { group in
            group.addTask {
                var sender: Task<Void, Never>?
                defer { sender?.cancel() }
                for await event in transport.events {
                    switch event {
                    case .rtc(.connected):
                        sender = Task {
                            for frame in 0..<450 {
                                if Task.isCancelled { return }
                                if let unit = try? H264AccessUnit(nalUnits: [Data([0x65]) + Data(repeating: 0x42, count: 5000)], timestamp: UInt32(frame * 3000)) {
                                    try? await transport.sendH264(unit)
                                }
                                try? await Task.sleep(for: .milliseconds(33))
                            }
                        }
                    case .rtc(.h264):
                        let snapshot = try await transport.snapshot()
                        if snapshot.engine.videoReceiverReports > 0 {
                            #expect(snapshot.engine.videoFractionLost != nil)
                            #expect(snapshot.engine.videoExtendedHighestSequence != nil)
                            #expect(snapshot.negotiatedVideo?.sendPayloadType != nil)
                            return
                        }
                    case .failed: throw TransportInteropTimeout()
                    default: break
                    }
                }
                throw TransportInteropTimeout()
            }
            group.addTask { try await Task.sleep(for: .seconds(15)); throw TransportInteropTimeout() }
            try await group.next()
            group.cancelAll()
        }
        await transport.close()
    } catch {
        await transport.close()
        throw error
    }
}

/// Requires the separate loopback-only str0m fixture on ports 18775/18776.
@Test(.enabled(if: ProcessInfo.processInfo.environment["TEAMZ_RTC_NETWORK_INTEROP"] == "1"))
func appleTransportInteroperatesWithIndependentPeer() async throws {
    let omitALPN = ProcessInfo.processInfo.environment["TEAMZ_RTC_NO_ALPN"] == "1"
    let transport = try AppleRTCTransport(configuration: .init(dataChannelEnabled: true, omitDTLSALPN: omitALPN))
    var request = URLRequest(url: URL(string: "http://127.0.0.1:18775/session")!)
    request.httpMethod = "POST"
    request.httpBody = Data(try await transport.makeOffer().utf8)
    request.setValue("application/sdp", forHTTPHeaderField: "Content-Type")
    request.timeoutInterval = 3
    let (answer, response) = try await URLSession.shared.data(for: request)
    #expect((response as? HTTPURLResponse)?.statusCode == 200)
    try await transport.applyAnswer(String(decoding: answer, as: UTF8.self))
    do {
        try await withThrowingTaskGroup(of: Void.self) { group in
            group.addTask {
                var connected = false, audio = false, video = false, text = false
                var sender: Task<Void, Never>?
                defer { sender?.cancel() }
                for await event in transport.events {
                    switch event {
                    case .rtc(.connected):
                        connected = true
                        sender = Task {
                            for frame in 0..<60 {
                                if Task.isCancelled { return }
                                try? await transport.sendOpus(Data([0xf8, 0xff, 0xfe]), timestamp: UInt64(frame * 960))
                                if let unit = try? H264AccessUnit(nalUnits: [Data([0x65]) + Data(repeating: 0x42, count: 5000)], timestamp: UInt32(frame * 3000)) {
                                    try? await transport.sendH264(unit)
                                }
                                try? await Task.sleep(for: .milliseconds(33))
                            }
                        }
                    case .rtc(.opus(let data, _)): audio = data == Data([0xf8, 0xff, 0xfe])
                    case .rtc(.h264(let unit, _, _, _, _)): video = !unit.nalUnits.isEmpty
                    case .rtc(.text(let data)): text = String(decoding: data, as: UTF8.self).contains("session.started")
                    case .failed(let message): Issue.record("Transport failure: \(message)"); throw TransportInteropTimeout()
                    default: break
                    }
                    if connected && audio && video && text { return }
                }
                throw TransportInteropTimeout()
            }
            group.addTask { try await Task.sleep(for: .seconds(8)); throw TransportInteropTimeout() }
            try await group.next()
            group.cancelAll()
        }
        let diagnostics = try await transport.snapshot()
        #expect(diagnostics.engine.selectedRoute != nil)
        #expect(diagnostics.engine.authenticatedSTUNReceived > 0)
        #expect(diagnostics.engine.dtlsStarted && diagnostics.engine.dtlsServerHelloReceived)
        #expect(diagnostics.engine.dtlsCertificateReceived && diagnostics.engine.dtlsConnected)
        #expect(diagnostics.engine.dataChannelReady && diagnostics.engine.dtlsDatagramsReceived > 0)
        #expect(diagnostics.datagramsSent > 0 && diagnostics.datagramsReceived > 0)
        await transport.close()
    } catch {
        await transport.close()
        throw error
    }
}
#endif
#if canImport(Network) && !os(watchOS)
/// The same independent peer, with an RTP-only offer and no SCTP association.
@Test(.enabled(if: ProcessInfo.processInfo.environment["TEAMZ_RTC_RTP_ONLY"] == "1"))
func appleTransportRTPOnlyInteroperatesWithIndependentPeer() async throws {
    let transport = try AppleRTCTransport(configuration: .init(videoEnabled: true, dataChannelEnabled: false))
    do {
        var request = URLRequest(url: URL(string: "http://127.0.0.1:18775/session")!)
        request.httpMethod = "POST"
        let offer = try await transport.makeOffer()
        #expect(!offer.contains("m=application"))
        request.httpBody = Data(offer.utf8); request.setValue("application/sdp", forHTTPHeaderField: "Content-Type"); request.timeoutInterval = 3
        let (answer, response) = try await URLSession.shared.data(for: request)
        #expect((response as? HTTPURLResponse)?.statusCode == 200)
        try await transport.applyAnswer(String(decoding: answer, as: UTF8.self))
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
                            for frame in 0..<60 {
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
                    case .rtc(.channelReady): Issue.record("RTP-only session opened SCTP")
                    case .failed(let message): Issue.record("Transport failure: \(message)"); throw TransportInteropTimeout()
                    default: break
                    }
                    if connected && audio && video { return }
                }
                throw TransportInteropTimeout()
            }
            group.addTask { try await Task.sleep(for: .seconds(8)); throw TransportInteropTimeout() }
            try await group.next(); group.cancelAll()
        }
        let snapshot = try await transport.snapshot()
        #expect(snapshot.engine.dtlsConnected && snapshot.negotiatedSRTPKeyBits != nil)
        #expect(!snapshot.engine.dataChannelReady)
        do { try await transport.sendText(Data("test".utf8)); Issue.record("Unnegotiated channel accepted text") }
        catch let error as SwiftRTCError { #expect(error.errorDescription == "The RTC data channel was not negotiated.") }
        await transport.close()
    } catch { await transport.close(); throw error }
}
#endif
#if canImport(Network) && !os(watchOS)
import Darwin

/// The fixture is configured to discard traffic from any port other than the
/// port in the offer. Its echo therefore checks the retained bidirectional socket.
@Test(.enabled(if: ProcessInfo.processInfo.environment["TEAMZ_RTC_HOST_CANDIDATES"] == "1"))
func hostCandidatePortCarriesICEAndMediaAndCloses() async throws {
    let transport = try AppleRTCTransport(configuration: .init(videoEnabled: true, dataChannelEnabled: false))
    let probe = Darwin.socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
    guard probe >= 0 else { throw TransportInteropTimeout() }
    defer { Darwin.close(probe) }
    do {
        let offer = try await transport.makeOfferWithHostCandidates()
        let samePreparedOffer = offer == (try await transport.makeOfferWithHostCandidates())
        let sameRegularOffer = offer == (try await transport.makeOffer())
        #expect(samePreparedOffer && sameRegularOffer)
        let lines = offer.split(whereSeparator: \.isNewline)
        guard let audio = lines.first(where: { $0.hasPrefix("m=audio ") }),
              let port = UInt16(audio.split(separator: " ")[1]) else { throw TransportInteropTimeout() }
        let candidates = lines.filter { $0.hasPrefix("a=candidate:") }
        let validCandidates = !candidates.isEmpty && !offer.contains("a=ice-options:trickle") &&
            candidates.contains { $0.contains(" 127.0.0.1 ") } &&
            candidates.allSatisfy { $0.split(separator: " ").count >= 8 && UInt16($0.split(separator: " ")[5]) == port }
        #expect(validCandidates)
        var local = sockaddr_in(); local.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        local.sin_family = sa_family_t(AF_INET); local.sin_addr.s_addr = in_addr_t(INADDR_ANY); local.sin_port = port.bigEndian
        func bindProbe() -> Int32 {
            withUnsafePointer(to: &local) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.bind(probe, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            } }
        }
        #expect(bindProbe() != 0)
        var request = URLRequest(url: URL(string: "http://127.0.0.1:18775/session")!)
        request.httpMethod = "POST"; request.httpBody = Data(offer.utf8)
        request.setValue("application/sdp", forHTTPHeaderField: "Content-Type"); request.timeoutInterval = 3
        let (answer, response) = try await URLSession.shared.data(for: request)
        #expect((response as? HTTPURLResponse)?.statusCode == 200)
        try await transport.applyAnswer(String(decoding: answer, as: UTF8.self))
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
                            for frame in 0..<60 {
                                if Task.isCancelled { return }
                                try? await transport.sendOpus(Data([0xf8,0xff,0xfe]), timestamp: UInt64(frame * 960))
                                if let unit = try? H264AccessUnit(nalUnits: [Data([0x65]) + Data(repeating: 0x42, count: 5000)], timestamp: UInt32(frame * 3000)) { try? await transport.sendH264(unit) }
                                try? await Task.sleep(for: .milliseconds(33))
                            }
                        }
                    case .rtc(.opus(let data, _)): audio = data == Data([0xf8,0xff,0xfe])
                    case .rtc(.h264(let unit, _, _, _, _)): video = !unit.nalUnits.isEmpty
                    case .failed: throw TransportInteropTimeout()
                    default: break
                    }
                    if connected && audio && video { return }
                }
                throw TransportInteropTimeout()
            }
            group.addTask { try await Task.sleep(for: .seconds(8)); throw TransportInteropTimeout() }
            try await group.next(); group.cancelAll()
        }
        let snapshot = try await transport.snapshot()
        #expect(snapshot.engine.authenticatedSTUNReceived > 0 && snapshot.engine.dtlsConnected)
        #expect(snapshot.datagramsSent > 0 && snapshot.datagramsReceived > 0)
        await transport.close(); await transport.close()
        #expect(bindProbe() == 0)
    } catch { await transport.close(); throw error }
}

@Test(.enabled(if: ProcessInfo.processInfo.environment["TEAMZ_RTC_HOST_CANDIDATES"] == "1"))
func cancellingHostEventConsumerReleasesSocket() async throws {
    let transport = try AppleRTCTransport()
    let offer = try await transport.makeOfferWithHostCandidates()
    guard let line = offer.split(whereSeparator: \.isNewline).first(where: { $0.hasPrefix("m=audio ") }),
          let port = UInt16(line.split(separator: " ")[1]) else { throw TransportInteropTimeout() }
    let observer = Task { for await _ in transport.events {} }
    observer.cancel(); await observer.value
    await transport.close()
    let probe = Darwin.socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
    guard probe >= 0 else { throw TransportInteropTimeout() }
    defer { Darwin.close(probe) }
    var local = sockaddr_in(); local.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
    local.sin_family = sa_family_t(AF_INET); local.sin_addr.s_addr = in_addr_t(INADDR_ANY); local.sin_port = port.bigEndian
    let result = withUnsafePointer(to: &local) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
        Darwin.bind(probe, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
    } }
    #expect(result == 0)
}
#endif
#if canImport(Network) && !os(watchOS)
@Test(.enabled(if: ProcessInfo.processInfo.environment["TEAMZ_RTC_HOST_CANDIDATES"] == "1"))
func unknownSourceDatagramsAreCountedAndNeverAdmitted() async throws {
    let transport = try AppleRTCTransport()
    do {
        let offer = try await transport.makeOfferWithHostCandidates()
        guard let line = offer.split(whereSeparator: \.isNewline).first(where: { $0.hasPrefix("m=audio ") }),
              let port = UInt16(line.split(separator: " ")[1]) else { throw TransportInteropTimeout() }
        let peer = Darwin.socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
        guard peer >= 0 else { throw TransportInteropTimeout() }
        defer { Darwin.close(peer) }
        var peerAddress = sockaddr_in(); peerAddress.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        peerAddress.sin_family = sa_family_t(AF_INET); peerAddress.sin_addr.s_addr = inet_addr("127.0.0.1")
        let bound = withUnsafePointer(to: &peerAddress) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
            Darwin.bind(peer, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
        } }
        guard bound == 0 else { throw TransportInteropTimeout() }
        var length = socklen_t(MemoryLayout<sockaddr_in>.size)
        let named = withUnsafeMutablePointer(to: &peerAddress) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
            getsockname(peer, $0, &length)
        } }
        guard named == 0 else { throw TransportInteropTimeout() }
        let peerPort = UInt16(bigEndian: peerAddress.sin_port)
        let answer = try RTCSDP.offer(ufrag: "remote12", password: String(repeating: "p", count: 24),
            fingerprint: Data(repeating: 0xaa, count: 32), ssrc: 123, videoSSRC: 456)
            .replacingOccurrences(of: "a=setup:actpass", with: "a=setup:passive") +
            "a=candidate:1 1 UDP 1234 127.0.0.1 \(peerPort) typ host\r\n"
        try await transport.applyAnswer(answer)
        var ready = try await transport.snapshot()
        for _ in 0..<100 {
            if ready.readyRoutes > 0 { break }
            try await Task.sleep(for: .milliseconds(10)); ready = try await transport.snapshot()
        }
        guard ready.readyRoutes > 0 else { throw TransportInteropTimeout() }
        let socket = Darwin.socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
        guard socket >= 0 else { throw TransportInteropTimeout() }
        defer { Darwin.close(socket) }
        var target = sockaddr_in(); target.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        target.sin_family = sa_family_t(AF_INET); target.sin_addr.s_addr = inet_addr("127.0.0.1"); target.sin_port = port.bigEndian
        var stun = Data(repeating: 0, count: 20); stun.replaceSubrange(4..<8, with: [0x21,0x12,0xa4,0x42])
        var wrongCookie = stun; wrongCookie[4] = 0
        let dtls = Data([22,0xfe,0xfd] + [UInt8](repeating: 0, count: 10))
        let rtp = Data([0x80,111] + [UInt8](repeating: 0, count: 10))
        for payload in [stun, wrongCookie, dtls, rtp] {
            let sent = payload.withUnsafeBytes { bytes in
                withUnsafePointer(to: &target) { pointer in pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    Darwin.sendto(socket, bytes.baseAddress, bytes.count, 0, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
                } }
            }
            #expect(sent == payload.count)
        }
        var snapshot = try await transport.snapshot()
        for _ in 0..<100 {
            if snapshot.unknownSourceDatagrams >= 4 { break }
            try await Task.sleep(for: .milliseconds(10))
            snapshot = try await transport.snapshot()
        }
        #expect(snapshot.unknownSourceDatagrams == 4 && snapshot.unknownSourceSTUN == 1 && snapshot.unknownSourceDTLS == 1)
        #expect(snapshot.datagramsReceived == 0 && snapshot.engine.datagramsReceived == 0 && !snapshot.engine.dtlsStarted)
        await transport.close()
    } catch { await transport.close(); throw error }
}
#endif
