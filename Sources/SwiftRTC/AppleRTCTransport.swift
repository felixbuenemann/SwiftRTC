#if canImport(Network) && !os(watchOS)
import Foundation
import Network
import Darwin

/// Owns UDP routes and the monotonic timer for one initial RTC session.
/// Engine, socket and Network.framework state are confined to a private serial queue.
@available(macOS 15, iOS 18, *)
public final class AppleRTCTransport: @unchecked Sendable {
    public struct VideoUnit: Sendable {
        public let unit: H264AccessUnit
        public let ssrc: UInt32
        public let mid: String
        public let generation: UInt64
        public let ordinal: UInt64
        public let sequence: UInt64
    }
    public enum Event: Sendable {
        /// At least one candidate route is ready; ICE may still be connecting.
        case ready
        case rtc(NativeRTCSession.Event)
        case failed(String)
        case closed
    }
    public struct Snapshot: Sendable {
        public let selectedRoute: Int?
        public let negotiatedSRTPKeyBits: Int?
        public let health: String
        public let remoteAudioPreferences: NativeRTCSession.AudioPreferences?
        public let negotiatedVideo: NativeRTCSession.VideoNegotiation?
        package let screenShareReceiveMID: String?
        package let canReceiveCamera: Bool
        public let engine: NativeRTCSession.Diagnostics
        /// Receive-audio diagnostic lines; see `NativeRTCSession.audioReceiveTimeline`.
        package let audioReceiveTimeline: [String]
        public let resolvingCandidates: Int
        public let readyRoutes: Int
        public let datagramsSubmitted: UInt64
        public let datagramsSent: UInt64
        /// Datagrams from registered routes passed to the engine.
        public let datagramsReceived: UInt64
        /// Unauthenticated datagrams discarded because their source was not a registered route.
        public let unknownSourceDatagrams: UInt64
        public let unknownSourceSTUN: UInt64
        public let unknownSourceDTLS: UInt64
        public let sendFailures: UInt64
        /// New sockets opened for the running call after a path loss, socket
        /// failure or quiet route, and moves the peer confirmed with a consent answer.
        public let socketSwaps: UInt64
        public let pathRecoveries: UInt64
        public let migratingPath: Bool
        /// The newest 32 path and socket events, in milliseconds since the
        /// transport started. They contain no addresses.
        public let pathEvents: [String]
        public let closed: Bool
        public let failure: String?
    }
    public enum TransportError: LocalizedError, Sendable {
        case closed
        case failed(String)
        case answerAlreadyApplied
        case noCandidates
        case hostGatheringUnavailable
        case offerAlreadyUsed
        public var errorDescription: String? {
            switch self {
            case .closed: "The RTC transport is closed."
            case .failed(let reason): reason
            case .answerAlreadyApplied: "An RTC answer was already applied."
            case .noCandidates: "The RTC answer has no usable UDP candidates."
            case .hostGatheringUnavailable: "Unable to prepare a local UDP candidate."
            case .offerAlreadyUsed: "The RTC answer has already been applied."
            }
        }
    }
    /// A single-consumer stream. Its newest 256 events are retained when the consumer is slow.
    public let events: AsyncStream<Event>
    public let videoWakeups: AsyncStream<Void>
    private let videoBuffer: EncodedVideoFrameBuffer
    private let coalesceVideo: Bool
    private let continuation: AsyncStream<Event>.Continuation
    private let queue = DispatchQueue(label: "teamz.rtc.transport", qos: .userInitiated)
    private let session: NativeRTCSession
    private var routes: [Int: NWConnection] = [:]
    private var routeAddresses: [Int: Address] = [:]
    private var hostSocket: Int32 = -1
    private var hostPort: UInt16 = 0
    private var hostSocketGeneration: UInt64 = 0
    private var rebindingHost = false
    private var pathMonitor: NWPathMonitor?
    private var pathSignature: String?
    private var migration = RTCSocketMigration()
    private var quietCheckAt: UInt64?
    private var pathEvents: [String] = []
    private let epoch = AppleRTCTransport.now()
#if DEBUG
    private var silencedHostGeneration: UInt64?
#endif
    private var hostReadSource: DispatchSourceRead?
    private var hostSocketClosing = false
    private var closeWaiters: [CheckedContinuation<Void, Never>] = []
    private var hostRoutes: [Int: sockaddr_in] = [:]
    private var preparedHostOffer: String?
    private var registered: Set<Int> = []
    private var nextRoute = 0
    private var pending = 0
    private var answerApplied = false
    private var stopped = false
    private var announcedReady = false
    private var timer: DispatchSourceTimer?
    private var armedDeadline: UInt64?
    private var sendsInFlight = 0
    private var datagramsSubmitted: UInt64 = 0
    private var datagramsSent: UInt64 = 0
    private var datagramsReceived: UInt64 = 0
    private var unknownSourceDatagrams: UInt64 = 0
    private var unknownSourceSTUN: UInt64 = 0
    private var unknownSourceDTLS: UInt64 = 0
    private var sendFailures: UInt64 = 0
    private var terminalFailure: String?
    private let maximumSendsInFlight = 2048

    public init(configuration: NativeRTCSession.Configuration = .init(), coalesceVideo: Bool = false) throws {
        self.coalesceVideo = coalesceVideo
        let buffer = EncodedVideoFrameBuffer(); videoBuffer = buffer; videoWakeups = buffer.wakeups
        session = try NativeRTCSession(configuration: configuration)
        let stream = AsyncStream<Event>.makeStream(bufferingPolicy: .bufferingNewest(256))
        events = stream.stream
        continuation = stream.continuation
        continuation.onTermination = { [weak self] _ in
            guard let self else { return }
            self.queue.async { self.stop(error: nil) }
        }
    }

    public func makeOffer() async throws -> String { try await perform { session in
        if let offer = self.preparedHostOffer { return offer }
        return try session.makeOffer()
    } }
    /// Gather actual local IPv4 host candidates on a retained UDP socket before signaling.
    /// This does not gather server-reflexive or relay candidates.
    public func makeOfferWithHostCandidates() async throws -> String {
        try Task.checkCancellation()
        let offer: String = try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { result in
                queue.async {
                    do {
                        guard !self.stopped else { throw TransportError.closed }
                        guard !self.answerApplied else { throw TransportError.offerAlreadyUsed }
                        if let offer = self.preparedHostOffer { result.resume(returning: offer); return }
                        let offer = try self.session.makeOffer()
                        let (socket, port, addresses) = try Self.prepareHostSocket()
                        do {
                            let gathered = try Self.addHostCandidates(offer: offer, addresses: addresses, port: port)
                            self.installHostSocket(socket, port: port)
                            self.preparedHostOffer = gathered
                            self.session.retainGatheredLocalDescription(gathered)
                            result.resume(returning: gathered)
                        } catch { Darwin.close(socket); throw error }
                    } catch { result.resume(throwing: error) }
                }
            }
        } onCancel: { Task { await self.close() } }
        try Task.checkCancellation()
        return offer
    }

    /// Bind the answer to an actual retained local socket before returning it
    /// to the call signaling owner.
    public func answerOfferWithHostCandidates(_ offer: String) async throws -> String {
        try await answerOfferWithHostCandidates(offer, meeting: false)
    }

    package func answerMeetingOfferWithHostCandidates(_ offer: String, wireMIDs: [String: String] = [:]) async throws -> String {
        try await answerOfferWithHostCandidates(offer, meeting: true, wireMIDs: wireMIDs)
    }

    private func answerOfferWithHostCandidates(_ offer: String, meeting: Bool, wireMIDs: [String: String] = [:]) async throws -> String {
        try Task.checkCancellation()
        let answer = try await withTaskCancellationHandler {
            try await perform { session in
                guard !self.answerApplied, self.preparedHostOffer == nil else { throw TransportError.offerAlreadyUsed }
                let (socket, port, addresses) = try Self.prepareHostSocket()
                do {
                    let result = try meeting ? session.answerMeetingOffer(offer, wireMIDs: wireMIDs) : session.answerOffer(offer)
                    let sdp = try Self.addHostCandidates(offer: result.sdp, addresses: addresses, port: port)
                    self.installHostSocket(socket, port: port)
                    session.retainGatheredLocalDescription(sdp)
                    self.answerApplied = true
                    self.startResolving(result.candidates)
                    return sdp
                } catch {
                    Darwin.close(socket)
                    throw error
                }
            }
        } onCancel: { Task { await self.close() } }
        try Task.checkCancellation()
        return answer
    }

    public func applyAnswer(_ sdp: String) async throws {
        try await withCheckedThrowingContinuation { (result: CheckedContinuation<Void, Error>) in
            queue.async {
                do {
                    guard !self.stopped else { throw TransportError.closed }
                    guard !self.answerApplied else { throw TransportError.answerAlreadyApplied }
                    let candidates = try self.session.applyAnswer(sdp)
                    self.answerApplied = true
                    guard !candidates.isEmpty else { self.stop(error: "No UDP candidates"); throw TransportError.noCandidates }
                    self.startResolving(candidates)
                    self.pump()
                    result.resume()
                } catch { result.resume(throwing: error) }
            }
        }
    }

    private func startResolving(_ candidates: [NativeRTCSession.Candidate]) {
        let bounded = candidates.prefix(32)
        pending = bounded.count
        for candidate in bounded { resolve(candidate) }
    }

    package func makeDirectionOffer(holding: Bool) async throws -> (id: UUID, sdp: String) {
        try await perform { try $0.makeDirectionOffer(holding: holding) }
    }
    package func canOfferDirectPresentation() async throws -> Bool {
        try await perform { $0.canOfferDirectPresentation }
    }
    package func canOfferDirectCamera() async throws -> Bool {
        try await perform { $0.canOfferDirectCamera }
    }
    package func makeDirectPresentationOffer(sending: Bool) async throws -> (id: UUID, sdp: String) {
        try await perform { try $0.makeDirectPresentationOffer(sending: sending) }
    }
    package func makeDirectCameraOffer(sending: Bool = true) async throws -> (id: UUID, sdp: String) {
        try await perform { try $0.makeDirectCameraOffer(sending: sending) }
    }
    package func cancelDirectionUpdate(id: UUID) async throws {
        try await perform { $0.cancelDirectionUpdate(id: id) }
    }
    package func applyDirectionAnswer(_ sdp: String, id: UUID) async throws -> RTCMediaDirectionUpdate {
        try await perform { session in
            let update = try session.applyDirectionAnswer(sdp, id: id)
            for reset in update.videoResets { self.videoBuffer.retire(mid: reset.mid) }
            return update
        }
    }
    package func prepareDirectionAnswer(_ sdp: String, holding: Bool, cameraSending: Bool? = nil) async throws -> RTCPeerMediaAnswer {
        try await perform { try $0.prepareDirectionAnswer(sdp, holding: holding, cameraSending: cameraSending) }
    }
    package func commitDirectionAnswer(id: UUID) async throws -> RTCMediaDirectionUpdate {
        try await perform { session in
            let update = try session.commitDirectionAnswer(id: id)
            for reset in update.videoResets { self.videoBuffer.retire(mid: reset.mid) }
            return update
        }
    }
    public func sendOpus(_ payload: Data, timestamp: UInt64) async throws {
        _ = try await sendOpus(payload, timestamp: timestamp, isCurrent: { true })
    }
    @discardableResult public func sendOpus(_ payload: Data, timestamp: UInt64, sourceID: UUID? = nil,
        isCurrent: @escaping @Sendable () -> Bool) async throws -> Bool {
        try await perform {
            guard isCurrent() else { return false }
            return try $0.sendOpusIfNegotiated(payload, timestamp: timestamp, now: Self.now(), sourceID: sourceID)
        }
    }
    public func sendH264(_ unit: H264AccessUnit) async throws {
        try await perform { try $0.sendH264(unit, now: Self.now()) }
    }
    package func canSendTelephoneEvent() async -> Bool {
        (try? await perform { $0.canSendTelephoneEvent }) == true
    }
    package func sendTelephoneDigits(_ digits: [Character], isCurrent: @escaping @Sendable () -> Bool) async throws {
        try await perform { try $0.sendTelephoneDigits(digits, now: Self.now(), isCurrent: isCurrent) }
    }
    public func screenShareSendProfile() async throws -> String? {
        try await perform { $0.screenShareSendProfile }
    }
    public func sendScreenShare(_ unit: H264AccessUnit, isCurrent: @escaping @Sendable () -> Bool) async throws {
        try await perform {
            guard isCurrent() else { return }
            try $0.sendScreenShare(unit, now: Self.now())
        }
    }
    /// Pull one fair batch after a video wakeup.
    public func takeVideoBatch(maximumUnits: Int = .max) -> [VideoUnit] {
        videoBuffer.takeBatch(maximumUnits: maximumUnits)
    }
    package func isCurrentVideoSource(_ unit: VideoUnit) -> Bool { videoBuffer.isCurrent(unit) }

    public func retireIncomingVideo(mid: String) async throws -> UInt64 {
        try await perform { session in
            let generation = session.retireIncomingVideo(mid: mid)
            self.videoBuffer.retire(mid: mid)
            return generation
        }
    }
    public func requestKeyFrame(ssrc: UInt32) async throws {
        try await perform { try $0.requestKeyFrame(ssrc: ssrc, now: Self.now()) }
    }
    public func sendBinary(_ data: Data) async throws {
        try await perform { try $0.sendBinary(data, now: Self.now()) }
    }
    public func sendText(_ utf8: Data) async throws {
        try await perform { try $0.sendText(utf8, now: Self.now()) }
    }
    package func mediaHealth() async -> RTCMediaHealth? {
        await withCheckedContinuation { result in
            queue.async {
                result.resume(returning: self.stopped ? nil : self.session.mediaHealth(now: Self.now()))
            }
        }
    }

    public func snapshot() async throws -> Snapshot {
        await withCheckedContinuation { result in
            queue.async {
                result.resume(returning: Snapshot(selectedRoute: self.session.selectedRoute,
                    negotiatedSRTPKeyBits: self.session.negotiatedSRTPKeyBits,
                    health: self.session.health(now: Self.now()), remoteAudioPreferences: self.session.remoteAudioPreferences,
                    negotiatedVideo: self.session.negotiatedVideo, screenShareReceiveMID: self.session.screenShareReceiveMID,
                    canReceiveCamera: self.session.canReceiveCamera,
                    engine: self.session.diagnostics, audioReceiveTimeline: self.session.audioReceiveTimeline,
                    resolvingCandidates: self.pending, readyRoutes: self.registered.count,
                    datagramsSubmitted: self.datagramsSubmitted, datagramsSent: self.datagramsSent,
                    datagramsReceived: self.datagramsReceived, unknownSourceDatagrams: self.unknownSourceDatagrams,
                    unknownSourceSTUN: self.unknownSourceSTUN, unknownSourceDTLS: self.unknownSourceDTLS, sendFailures: self.sendFailures,
                    socketSwaps: self.migration.swaps, pathRecoveries: self.migration.recoveries,
                    migratingPath: self.migration.active, pathEvents: self.pathEvents,
                    closed: self.stopped, failure: self.terminalFailure))
            }
        }
    }
    public func close() async {
        await withCheckedContinuation { result in
            queue.async {
                if self.hostReadSource != nil || self.hostSocketClosing {
                    self.closeWaiters.append(result)
                    self.stop(error: nil)
                } else { self.stop(error: nil); result.resume() }
            }
        }
    }

    private func perform<T: Sendable>(_ operation: @escaping @Sendable (NativeRTCSession) throws -> T) async throws -> T {
        try await withCheckedThrowingContinuation { result in
            queue.async {
                do {
                    guard !self.stopped else { throw Self.terminalCommandError(self.terminalFailure) }
                    let value = try operation(self.session)
                    self.pump()
                    result.resume(returning: value)
                } catch {
                    self.pump()
                    result.resume(throwing: error)
                }
            }
        }
    }
    private static func now() -> UInt64 { DispatchTime.now().uptimeNanoseconds / 1_000_000 }

    private struct Address: Sendable {
        let host: String
        let bytes: Data
        let port: UInt16
    }
    private func resolve(_ candidate: NativeRTCSession.Candidate) {
        // DNS may block; it never runs on the engine's serial queue.
        DispatchQueue.global(qos: .utility).async {
            let addresses = Self.addresses(host: candidate.host, port: candidate.port)
            self.queue.async {
                guard !self.stopped else { return }
                self.pending -= 1
                let available = max(0, 32 - self.routes.count - self.hostRoutes.count)
                let eligible = self.hostSocket >= 0 ? addresses.filter { $0.bytes.count == 4 } : addresses
                for address in eligible.prefix(available) {
                    if self.hostSocket >= 0 { self.registerHostRoute(address) } else { self.connect(address) }
                }
                self.checkExhausted()
            }
        }
    }
    private static func addresses(host: String, port: UInt16) -> [Address] {
        var hints = addrinfo(ai_flags: 0, ai_family: AF_UNSPEC, ai_socktype: SOCK_DGRAM, ai_protocol: IPPROTO_UDP, ai_addrlen: 0, ai_canonname: nil, ai_addr: nil, ai_next: nil)
        var head: UnsafeMutablePointer<addrinfo>?
        guard getaddrinfo(host, String(port), &hints, &head) == 0, let head else { return [] }
        defer { freeaddrinfo(head) }
        var values: [Address] = []
        var cursor: UnsafeMutablePointer<addrinfo>? = head
        while let entry = cursor {
            let info = entry.pointee
            if let sa = info.ai_addr {
                var name = [CChar](repeating: 0, count: Int(NI_MAXHOST))
                if getnameinfo(sa, info.ai_addrlen, &name, socklen_t(name.count), nil, 0, NI_NUMERICHOST) == 0 {
                    let bytes: Data?
                    if info.ai_family == AF_INET {
                        var address = UnsafeRawPointer(sa).assumingMemoryBound(to: sockaddr_in.self).pointee.sin_addr
                        bytes = withUnsafeBytes(of: &address) { Data($0) }
                    } else if info.ai_family == AF_INET6 {
                        var address = UnsafeRawPointer(sa).assumingMemoryBound(to: sockaddr_in6.self).pointee.sin6_addr
                        bytes = withUnsafeBytes(of: &address) { Data($0) }
                    } else { bytes = nil }
                    if let bytes {
                        let numericHost = String(decoding: name.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
                        values.append(Address(host: numericHost, bytes: bytes, port: port))
                    }
                }
            }
            cursor = info.ai_next
        }
        return values
    }
    private static func prepareHostSocket() throws -> (Int32, UInt16, [String]) {
        var list: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&list) == 0, let first = list else { throw TransportError.hostGatheringUnavailable }
        defer { freeifaddrs(first) }
        var hosts: Set<String> = [], loopbacks: Set<String> = []
        var cursor: UnsafeMutablePointer<ifaddrs>? = first
        while let entry = cursor {
            let interface = entry.pointee
            if let address = interface.ifa_addr, address.pointee.sa_family == UInt8(AF_INET),
               interface.ifa_flags & UInt32(IFF_UP) != 0 {
                let ipv4 = UnsafeRawPointer(address).assumingMemoryBound(to: sockaddr_in.self).pointee.sin_addr
                var copy = ipv4, buffer = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
                if inet_ntop(AF_INET, &copy, &buffer, socklen_t(buffer.count)) != nil {
                    let host = String(decoding: buffer.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
                    if host != "0.0.0.0" {
                        if interface.ifa_flags & UInt32(IFF_LOOPBACK) != 0 { loopbacks.insert(host) } else { hosts.insert(host) }
                    }
                }
            }
            cursor = interface.ifa_next
        }
        // Keep real interfaces first and loopback at lower priority for local peers.
        let addresses = Array((hosts.sorted() + loopbacks.sorted()).prefix(16))
        guard !addresses.isEmpty else { throw TransportError.hostGatheringUnavailable }
        let (fd, port) = try bindHostSocket(port: 0)
        return (fd, port, addresses)
    }
    /// A nonblocking IPv4 UDP socket on every interface, on `port` or, for zero, any free one.
    private static func bindHostSocket(port requested: UInt16) throws -> (Int32, UInt16) {
        let fd = Darwin.socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
        guard fd >= 0 else { throw TransportError.hostGatheringUnavailable }
        var success = false
        defer { if !success { Darwin.close(fd) } }
        guard fcntl(fd, F_SETFL, O_NONBLOCK) == 0, fcntl(fd, F_SETFD, FD_CLOEXEC) == 0 else { throw TransportError.hostGatheringUnavailable }
        var local = sockaddr_in()
        local.sin_len = UInt8(MemoryLayout<sockaddr_in>.size); local.sin_family = sa_family_t(AF_INET)
        local.sin_addr.s_addr = in_addr_t(INADDR_ANY); local.sin_port = requested.bigEndian
        let bound = withUnsafePointer(to: &local) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { Darwin.bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) }
        }
        guard bound == 0 else { throw TransportError.hostGatheringUnavailable }
        var length = socklen_t(MemoryLayout<sockaddr_in>.size)
        let named = withUnsafeMutablePointer(to: &local) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(fd, $0, &length) }
        }
        let port = UInt16(bigEndian: local.sin_port)
        guard named == 0, port > 0 else { throw TransportError.hostGatheringUnavailable }
        success = true
        return (fd, port)
    }
    private static func addHostCandidates(offer: String, addresses: [String], port: UInt16) throws -> String {
        guard !addresses.isEmpty, port > 0 else { throw TransportError.hostGatheringUnavailable }
        var lines = offer.components(separatedBy: "\r\n")
        lines.removeAll { $0 == "a=ice-options:trickle" || $0.isEmpty }
        guard let audio = lines.firstIndex(where: { $0.hasPrefix("m=audio 9 ") }) else { throw TransportError.hostGatheringUnavailable }
        let end = lines[(audio + 1)...].firstIndex(where: { $0.hasPrefix("m=") }) ?? lines.endIndex
        let section = lines[(audio + 1)..<end]
        guard let mid = section.firstIndex(where: { $0.hasPrefix("a=mid:") }),
              let connection = section.firstIndex(of: "c=IN IP4 0.0.0.0") else { throw TransportError.hostGatheringUnavailable }
        lines[audio] = "m=audio \(port) " + lines[audio].dropFirst("m=audio 9 ".count)
        lines[connection] = "c=IN IP4 \(addresses[0])"
        let candidates = addresses.enumerated().map { index, address in
            "a=candidate:\(index + 1) 1 UDP \(2_130_706_431 - index * 256) \(address) \(port) typ host"
        } + ["a=end-of-candidates"]
        lines.insert(contentsOf: candidates, at: mid + 1)
        return lines.joined(separator: "\r\n") + "\r\n"
    }

    private func installHostSocket(_ socket: Int32, port: UInt16) {
        hostSocket = socket; hostPort = port; hostSocketGeneration &+= 1
        let source = DispatchSource.makeReadSource(fileDescriptor: socket, queue: queue)
        source.setEventHandler { [weak self] in self?.readHostDatagrams() }
        source.setCancelHandler { [weak self] in
            Darwin.close(socket)
            self?.hostSocketClosed()
        }
        hostReadSource = source
        source.resume()
        if pathMonitor == nil { startPathMonitor() }
    }
    private func hostSocketClosed() {
        hostSocketClosing = false
        if rebindingHost { rebindingHost = false; if !stopped { finishHostRebind() } }
        let waiters = closeWaiters; closeWaiters.removeAll()
        for waiter in waiters { waiter.resume() }
    }
    private func registerHostRoute(_ address: Address) {
        guard hostSocket >= 0, address.bytes.count == 4, address.port > 0,
              !hostRoutes.values.contains(where: { $0.sin_addr.s_addr == address.bytes.withUnsafeBytes { $0.loadUnaligned(as: UInt32.self) } && UInt16(bigEndian: $0.sin_port) == address.port }) else { return }
        var remote = sockaddr_in()
        remote.sin_len = UInt8(MemoryLayout<sockaddr_in>.size); remote.sin_family = sa_family_t(AF_INET)
        remote.sin_addr.s_addr = address.bytes.withUnsafeBytes { $0.loadUnaligned(as: UInt32.self) }
        remote.sin_port = address.port.bigEndian
        let id = nextRoute; nextRoute += 1
        hostRoutes[id] = remote
        do {
            try session.addRoute(id: id, remoteAddress: address.bytes, port: address.port, now: Self.now())
            registered.insert(id)
            if !announcedReady { announcedReady = true; publish(.ready) }
            pump()
        } catch { hostRoutes.removeValue(forKey: id); registered.remove(id) }
    }
    private func sendHostDatagram(_ data: Data, to target: sockaddr_in, route: Int) {
        guard hostSocket >= 0 else { return }
        var remote = target
        datagramsSubmitted &+= 1
#if DEBUG
        if silencedHostGeneration == hostSocketGeneration { return }
#endif
        let sent = data.withUnsafeBytes { bytes in
            withUnsafePointer(to: &remote) { pointer in
                pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    Darwin.sendto(hostSocket, bytes.baseAddress, bytes.count, 0, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
        }
        if sent == data.count { datagramsSent &+= 1 }
        else {
            let code = errno
            sendFailures &+= 1
            if Self.socketIsDead(code) { socketFailed("UDP socket failed") }
            else if Self.pathIsDown(code), session.selectedRoute != nil { beginMigration(.pathLost, "UDP send: no route") }
        }
    }
    private static func socketIsDead(_ code: Int32) -> Bool { [EBADF, ENOTSOCK, EPIPE, ENOTCONN].contains(code) }
    private static func pathIsDown(_ code: Int32) -> Bool { [ENETDOWN, ENETUNREACH, EHOSTUNREACH, EADDRNOTAVAIL].contains(code) }
    private func readHostDatagrams() {
        guard hostSocket >= 0, !stopped else { return }
        var buffer = [UInt8](repeating: 0, count: 2048)
        // The socket and the timer share this serial queue. Rearm the timer
        // once after the read turn while forwarding events as they arrive.
        var receivedDatagram = false
        defer { if receivedDatagram { schedule() } }
        // Bound each queue turn so media submission and teardown stay responsive.
        for _ in 0..<32 {
            var source = sockaddr_in(), length = socklen_t(MemoryLayout<sockaddr_in>.size)
            let count = withUnsafeMutablePointer(to: &source) { pointer in
                pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    Darwin.recvfrom(hostSocket, &buffer, buffer.count, 0, $0, &length)
                }
            }
            if count < 0 {
                if errno == EAGAIN || errno == EWOULDBLOCK { return }
                if errno == EINTR { continue }
                socketFailed("UDP receive failed"); return
            }
            guard count > 0, source.sin_family == sa_family_t(AF_INET) else { continue }
#if DEBUG
            if silencedHostGeneration == hostSocketGeneration { continue }
#endif
            guard let route = hostRoutes.first(where: { $0.value.sin_addr.s_addr == source.sin_addr.s_addr && $0.value.sin_port == source.sin_port })?.key,
                  registered.contains(route) else {
                unknownSourceDatagrams &+= 1
                // These are untrusted byte signatures, not proof of valid STUN/DTLS.
                if count >= 20, buffer[0] & 0xc0 == 0, buffer[4...7].elementsEqual([0x21,0x12,0xa4,0x42]) {
                    unknownSourceSTUN &+= 1
                } else if count >= 13, (20...63).contains(buffer[0]), buffer[1] == 0xfe, [0xfd,0xff].contains(buffer[2]) {
                    unknownSourceDTLS &+= 1
                }
                continue
            }
            datagramsReceived &+= 1
            do { try session.receive(Data(buffer.prefix(count)), route: route, now: Self.now()) }
            catch { stop(error: Self.failureDescription(stage: "RTC receive failed", error: error)); return }
            confirmPath()
            receivedDatagram = true
            drainEvents()
            if stopped { return }
        }
    }
    private func connect(_ address: Address) {
        guard let port = NWEndpoint.Port(rawValue: address.port) else { return }
        let id = nextRoute
        nextRoute += 1
        routeAddresses[id] = address
        routes[id] = dial(id, address, port: port)
    }
    /// One connected UDP socket to a candidate. Its callbacks count only while
    /// it is still the socket of that route, so a replaced socket ends quietly.
    private func dial(_ id: Int, _ address: Address, port: NWEndpoint.Port) -> NWConnection {
        let connection = NWConnection(host: NWEndpoint.Host(address.host), port: port, using: .udp)
        connection.stateUpdateHandler = { [weak self, weak connection] state in
            guard let self, let connection, !self.stopped, self.routes[id] === connection else { return }
            switch state {
            case .ready:
                if self.isSelected(id) {
                    // A new socket of the running call: ask the peer to confirm it.
                    self.note(Self.now(), "new socket ready")
                    do { try self.session.checkConsent(now: Self.now()) }
                    catch { self.stop(error: Self.failureDescription(stage: "RTC consent failed", error: error)); return }
                    self.receive(connection, id: id); self.pump()
                    return
                }
                guard !self.registered.contains(id) else { return }
                do {
                    try self.session.addRoute(id: id, remoteAddress: address.bytes, port: address.port, now: Self.now())
                    self.registered.insert(id)
                    if !self.announcedReady { self.announcedReady = true; self.publish(.ready) }
                    guard !self.stopped else { return }
                    self.receive(connection, id: id)
                    self.pump()
                } catch { self.remove(id); self.checkExhausted() }
            case .waiting:
                if self.isSelected(id) { self.beginMigration(.pathLost, "UDP route waiting for a path") }
            case .failed, .cancelled:
                if self.isSelected(id) { self.socketFailed("UDP route failed") }
                else { self.remove(id); self.checkExhausted() }
            default: break
            }
        }
        connection.pathUpdateHandler = { [weak self, weak connection] path in
            guard let self, let connection, !self.stopped, self.routes[id] === connection, self.isSelected(id),
                  path.status != .satisfied else { return }
            self.beginMigration(.pathLost, "UDP route path \(path.status)")
        }
        connection.start(queue: queue)
        return connection
    }
    private func receive(_ connection: NWConnection, id: Int) {
        connection.receiveMessage { [weak self, weak connection] data, _, _, error in
            guard let self, let connection, !self.stopped, self.routes[id] === connection else { return }
            if error != nil {
                if self.isSelected(id) { self.socketFailed("UDP receive failed") }
                else { self.remove(id); self.checkExhausted() }
                return
            }
            if let data, !data.isEmpty {
                self.datagramsReceived &+= 1
                do { try self.session.receive(data, route: id, now: Self.now()) }
                catch { self.stop(error: Self.failureDescription(stage: "RTC receive failed", error: error)); return }
                self.confirmPath()
                self.pump()
            }
            self.receive(connection, id: id)
        }
    }
    private func isSelected(_ id: Int) -> Bool { session.selectedRoute == id && registered.contains(id) }
    private func remove(_ id: Int) {
        routes.removeValue(forKey: id)?.cancel()
        routeAddresses.removeValue(forKey: id)
        hostRoutes.removeValue(forKey: id)
        if registered.remove(id) != nil {
            do { try session.removeRoute(id); pump() }
            catch { stop(error: "Selected UDP route lost") }
        }
    }
    private func checkExhausted() {
        if answerApplied && pending == 0 && routes.isEmpty && hostRoutes.isEmpty && !stopped { stop(error: "No UDP candidate routes available") }
    }
    private func pump() {
        drainEvents()
        schedule()
    }
    private func drainEvents() {
        guard !stopped else { return }
        for event in session.takeEvents() {
            if case .datagram(let id, let data) = event {
                guard registered.contains(id) else { continue }
                if let address = hostRoutes[id] { sendHostDatagram(data, to: address, route: id); if stopped { return }; continue }
                guard let connection = routes[id] else { continue }
                guard sendsInFlight < maximumSendsInFlight else { stop(error: "UDP send queue exhausted"); return }
                sendsInFlight += 1
                datagramsSubmitted &+= 1
                connection.send(content: data, completion: .contentProcessed { [weak self, weak connection] error in
                    guard let self, !self.stopped else { return }
                    self.sendsInFlight -= 1
                    // A replaced socket's sends end quietly.
                    guard let connection, self.routes[id] === connection else { return }
                    if error == nil { self.datagramsSent &+= 1; return }
                    self.sendFailures &+= 1
                    if self.isSelected(id) { self.beginMigration(.pathLost, "UDP send failed") }
                    else { self.remove(id); self.checkExhausted() }
                })
            } else { routeRTCEvent(event); if stopped { return } }
        }
    }
    // Called only on the transport queue in production.
    func routeRTCEvent(_ event: NativeRTCSession.Event) {
        if coalesceVideo, case .h264(let unit, let ssrc, let mid, let generation, let ordinal) = event {
            videoBuffer.yield(unit, ssrc: ssrc, mid: mid, generation: generation, ordinal: ordinal,
                              presentationMID: session.presentationMIDForVideoRouting)
        } else {
            if coalesceVideo, case .remoteVideoEnded(let ssrc, let mid, let ordinal) = event {
                videoBuffer.retire(ssrc: ssrc, mid: mid, ordinal: ordinal)
            }
            publish(.rtc(event))
        }
    }
    private func publish(_ event: Event) {
        if case .dropped = continuation.yield(event) { stop(error: "RTC event buffer exhausted") }
    }
    private func schedule() {
        guard !stopped else { return }
        if timer == nil {
            let source = DispatchSource.makeTimerSource(queue: queue)
            source.setEventHandler { [weak self] in
                guard let self, !self.stopped else { return }
                self.armedDeadline = nil
                let now = Self.now()
                do { try self.session.tick(now: now); self.superviseRoute(now: now); self.pump() }
                catch { self.stop(error: Self.failureDescription(stage: "RTC timer failed", error: error)) }
            }
            timer = source
            source.resume()
        }
        let nextDeadline = [session.nextDeadline, routeDeadline()].compactMap { $0 }.min()
        guard nextDeadline != armedDeadline else { return }
        armedDeadline = nextDeadline
        guard let deadline = nextDeadline else {
            timer?.schedule(deadline: .distantFuture)
            return
        }
        let current = Self.now()
        let delay = deadline > current ? deadline - current : 0
        timer?.schedule(deadline: .now() + .milliseconds(Int(min(delay, UInt64(Int.max)))))
    }
    // MARK: Moving the running call to a new socket

    /// When the selected route should next be looked at: the next new socket
    /// of a move, or when it would have been quiet for too long.
    private func routeDeadline() -> UInt64? {
        guard session.selectedRoute != nil else { return nil }
        if migration.active { return migration.nextReplacement }
        if quietCheckAt == nil { quietCheckAt = migration.quietCheck(lastInbound: session.lastInboundAt ?? Self.now()) }
        return quietCheckAt
    }
    /// Ends a move once the peer answered a consent check sent after it began.
    @discardableResult private func confirmPath(now: UInt64 = AppleRTCTransport.now()) -> Bool {
        guard migration.active, let took = migration.confirm(consentAt: session.consentAt, now: now) else { return false }
        note(now, "peer confirmed the path after \(took) ms; new sockets=\(migration.sockets)")
        quietCheckAt = nil
        return true
    }
    private func superviseRoute(now: UInt64) {
        guard !stopped, session.selectedRoute != nil else { return }
        if migration.active {
            if confirmPath(now: now) { return }
            let wasExhausted = migration.exhausted
            if migration.takeReplacement(now: now) { replaceSocket() }
            else if !wasExhausted, migration.exhausted { note(now, "no new sockets left; waiting for consent") }
            return
        }
        guard let check = quietCheckAt, now >= check else { return }
        let last = session.lastInboundAt ?? 0
        quietCheckAt = nil
        if migration.isQuiet(lastInbound: last, now: now) { beginMigration(.quiet, "no packets for \(now - min(now, last)) ms") }
    }
    /// Starts a move. The current socket may still work, so the peer is asked
    /// for consent on it first; its answer ends the move without a new socket.
    private func beginMigration(_ trigger: RTCSocketMigration.Trigger, _ reason: String) {
        guard !stopped else { return }
        let now = Self.now()
        guard migration.begin(trigger, now: now) else { return }
        note(now, "\(trigger.rawValue): \(reason)")
        if trigger != .socketFailed {
            do { try session.checkConsent(now: now) }
            catch { stop(error: Self.failureDescription(stage: "RTC consent failed", error: error)); return }
        }
        pumpSoon()
    }
    /// The socket of the running call is unusable. It is replaced at once while
    /// the move may open sockets; before ICE selects a route it ends the call.
    private func socketFailed(_ reason: String) {
        guard !stopped else { return }
        guard session.selectedRoute != nil else { stop(error: reason); return }
        beginMigration(.socketFailed, reason)
        guard migration.takeReplacement(now: Self.now()) else { stop(error: reason); return }
        replaceSocket()
    }
    /// A new socket to the same selected remote candidate. The engine keeps
    /// its keys and counters and asks the peer to confirm the new socket.
    private func replaceSocket() {
        if hostReadSource != nil || rebindingHost { replaceHostSocket(); return }
        guard let id = session.selectedRoute, let address = routeAddresses[id], let old = routes[id],
              let port = NWEndpoint.Port(rawValue: address.port) else { return }
        note(Self.now(), "new socket \(migration.sockets)")
        routes[id] = dial(id, address, port: port)
        old.cancel()
    }
    /// The read source's cancel handler closes the old socket, then binds the
    /// new one, on the same port when it is free, so the peer sees the same
    /// local address whenever the interface stayed.
    private func replaceHostSocket() {
        guard let source = hostReadSource, !rebindingHost else { return }
        note(Self.now(), "new socket \(migration.sockets)")
        rebindingHost = true; hostSocketClosing = true; hostSocket = -1; hostReadSource = nil
        source.cancel()
    }
    private func finishHostRebind() {
        do {
            let previous = hostPort
            let (socket, port) = try (try? Self.bindHostSocket(port: previous)) ?? Self.bindHostSocket(port: 0)
            if port != previous { note(Self.now(), "previous port taken; the peer must accept a new local port") }
            installHostSocket(socket, port: port)
            try session.checkConsent(now: Self.now())
            pump()
        } catch { stop(error: "UDP socket could not be replaced") }
    }
    private func startPathMonitor() {
        let monitor = NWPathMonitor()
        monitor.pathUpdateHandler = { [weak self] path in self?.pathChanged(path) }
        pathMonitor = monitor
        monitor.start(queue: queue)
    }
    /// A path change is a reason to confirm the route; a lost path starts a move.
    private func pathChanged(_ path: NWPath) {
        let signature = "\(path.status) " + path.availableInterfaces.map(\.name).joined(separator: ",")
        guard signature != pathSignature, !stopped else { return }
        let first = pathSignature == nil
        pathSignature = signature
        guard !first, session.selectedRoute != nil else { return }
        let kinds = path.availableInterfaces.map { interface in
            switch interface.type {
            case .wifi: "wifi"
            case .cellular: "cellular"
            case .wiredEthernet: "wired"
            case .loopback: "loopback"
            default: "other"
            }
        }
        if path.status == .satisfied { beginMigration(.pathChanged, "network path changed to \(kinds.joined(separator: ","))") }
        else { beginMigration(.pathLost, "network path \(path.status)") }
    }
    private func note(_ now: UInt64, _ text: String) {
        if pathEvents.count == 32 { pathEvents.removeFirst() }
        pathEvents.append("\(now - min(now, epoch)) ms \(text)")
    }
    private func pumpSoon() { queue.async { [weak self] in self?.pump() } }

    // Never surface peer-controlled error strings: these classifications contain only
    // fixed, locally authored values. In particular, packet-reader errors embed offsets.
    // Reviewed exact literals only; dynamic parser diagnostics may include values.
    private static let safeRTCErrorLiterals: Set<String> = [
        "A SHA-256 DTLS fingerprint is required.",
        "All active media must share one BUNDLE transport and unique MIDs.",
        "An Opus section is required.",
        "Apple AES operation failed.",
        "BUNDLE payload type collides with Opus.",
        "Conflicting DTLS fragments.",
        "Could not allocate compressed H.264 block.",
        "Could not create H.264 sample buffer.",
        "Could not create a DTLS identity.",
        "Could not extract compressed H.264 data.",
        "Could not populate compressed H.264 block.",
        "DTLS 1.2 is required.",
        "DTLS Finished authentication failed.",
        "DTLS already started.",
        "DTLS certificate does not match the authenticated SDP fingerprint.",
        "DTLS client Finished authentication failed.",
        "DTLS client certificate signature failed.",
        "DTLS data is unavailable or too large.",
        "DTLS fragment budget exhausted.",
        "DTLS handshake limit exceeded.",
        "DTLS handshake timed out.",
        "DTLS key lifetime exceeded.",
        "DTLS receive queue exhausted.",
        "DTLS renegotiation is unsupported.",
        "DTLS requires EMS and P-256 ECDSA/ECDH.",
        "DTLS requires P-256 or P-384 ECDH.",
        "DTLS requires SRTP AES-GCM without MKI.",
        "DTLS requires a named ECDH curve.",
        "DTLS requires uncompressed EC points.",
        "DTLS send queue exhausted.",
        "DTLS server key signature failed.",
        "DTLS transcript too large.",
        "Duplicate DTLS ServerHello.",
        "Duplicate DTLS extension.",
        "Duplicate Opus format parameters.",
        "Duplicate incoming video SSRC range.",
        "Each media section needs one MID.",
        "Empty FU-A fragment.",
        "Empty STAP-A NAL unit.",
        "Empty STAP-A.",
        "Encoded H.264 sample exceeds the frame budget.",
        "Exactly one Opus audio section is supported.",
        "Expected a ready H.264 sample buffer.",
        "H.264 format is missing parameter sets.",
        "H.264 fragment budget exhausted.",
        "H.264 frame exceeds the RTP packet budget.",
        "H.264 reassembly budget exhausted.",
        "H.264 sample needs a numeric presentation timestamp.",
        "ICE consent expired.",
        "Incomplete DTLS server flight.",
        "Interleaved H.264 aggregation.",
        "Interleaved SCTP messages were not negotiated.",
        "Invalid AES block.",
        "Invalid AVCC NAL length.",
        "Invalid AVCC data.",
        "Invalid DTLS ALPN protocol.",
        "Invalid DTLS ALPN.",
        "Invalid DTLS ClientHello.",
        "Invalid DTLS SRTP profile list.",
        "Invalid DTLS ServerHello.",
        "Invalid DTLS cipher list.",
        "Invalid DTLS client ECDH point.",
        "Invalid DTLS cookie.",
        "Invalid DTLS fingerprint.",
        "Invalid DTLS fragment.",
        "Invalid DTLS negotiation vector.",
        "Invalid DTLS session identifier.",
        "Invalid ECDH point.",
        "Invalid FU-A header.",
        "Invalid H.264 NAL header.",
        "Invalid H.264 RTP payload budget.",
        "Invalid H.264 parameter set.",
        "Invalid ICE address.",
        "Invalid ICE credentials.",
        "Invalid ICE host.",
        "Invalid Opus format parameters.",
        "Invalid Opus receive preference.",
        "Invalid RTCP packet.",
        "Invalid RTP datagram budget.",
        "Invalid RTP header extension.",
        "Invalid SCTP INIT ACK.",
        "Invalid SCTP INIT parameter.",
        "Invalid SCTP acknowledgment.",
        "Invalid SCTP channel configuration.",
        "Invalid SCTP chunk.",
        "Invalid SCTP gap ACK.",
        "Invalid SCTP message size.",
        "Invalid SCTP reset parameter.",
        "Invalid SCTP shutdown.",
        "Invalid SDP codec mapping.",
        "Invalid SDP version.",
        "Invalid SRTP derivation.",
        "Invalid SRTP session keys.",
        "Invalid STUN attribute.",
        "Invalid STUN fingerprint.",
        "Invalid STUN header.",
        "Invalid STUN integrity.",
        "Invalid STUN size.",
        "Invalid STUN transaction.",
        "Invalid certificate list.",
        "Invalid certificate request.",
        "Invalid empty event channel message.",
        "Invalid event channel message.",
        "Invalid incoming video FID association.",
        "Invalid incoming video SSRC range.",
        "Invalid integer width.",
        "Invalid local DTLS identity.",
        "Invalid or oversized H.264 access unit.",
        "Invalid or oversized SCTP message fragments.",
        "Invalid outgoing RTP packet.",
        "Invalid random buffer size.",
        "Missing DTLS ClientHello.",
        "Missing DTLS ECDH key.",
        "Missing DTLS SRTP profile.",
        "Missing DTLS negotiation extension.",
        "Missing DTLS peer fingerprint.",
        "Missing DTLS write keys.",
        "Missing FU-A end.",
        "Missing SCTP state cookie.",
        "Missing SRTP exporter.",
        "Missing or conflicting FU-A start.",
        "Multiple Opus RED payload types are unsupported.",
        "Nested STAP-A or invalid NAL.",
        "No supported UDP candidates.",
        "Only one-byte MID extension IDs 1...14 are supported.",
        "Opus packet exceeds the RTP datagram budget.",
        "Overlapping DTLS fragments disagree.",
        "Overlapping FU-A starts.",
        "Oversized H.264 parameter set.",
        "Peer must negotiate extended master secret and SRTP AES-GCM.",
        "Peer requires an unsupported client signature.",
        "RTP requires secure AVPF and RTCP multiplexing.",
        "SCTP already started.",
        "SCTP association timed out.",
        "SCTP buffered event budget exhausted.",
        "SCTP event channel is unavailable or message is invalid.",
        "SCTP ordered message sequence mismatch.",
        "SCTP send queue exhausted.",
        "SDP answer too large.",
        "STUN fingerprint mismatch.",
        "STUN fingerprint must be last.",
        "STUN packet is too large.",
        "Swift WebRTC output queue exhausted.",
        "Swift engine already has an answer.",
        "System random generator unavailable.",
        "The DTLS server does not support SCTP data channels.",
        "The RTC data channel was not negotiated.",
        "The Swift event channel closed.",
        "The Swift event channel is not ready.",
        "The answer added video that was not offered.",
        "The answer must select an active or passive DTLS role.",
        "The peer aborted the SCTP association.",
        "The peer ended the DTLS handshake or connection.",
        "The peer reported an SCTP protocol error.",
        "The reliable event channel timed out.",
        "Too many ICE candidates.",
        "Too many SDP media sections.",
        "Too many STUN attributes.",
        "Truncated authenticated packet.",
        "Unauthenticated STUN attribute.",
        "Unexpected DCEP control message.",
        "Unexpected DTLS ClientHello.",
        "Unexpected DTLS Finished.",
        "Unexpected DTLS application protocol.",
        "Unexpected DTLS certificate verification.",
        "Unexpected DTLS certificate.",
        "Unexpected DTLS client Finished.",
        "Unexpected DTLS client certificate.",
        "Unexpected DTLS client key exchange.",
        "Unexpected DTLS cookie exchange.",
        "Unexpected DTLS key exchange.",
        "Unexpected DTLS renegotiation.",
        "Unexpected certificate request.",
        "Unfinished H.264 fragment.",
        "Unknown SCTP reset stream.",
        "Unsupported DTLS application protocol.",
        "Unsupported DTLS cipher or compression.",
        "Unsupported DTLS cipher suite.",
        "Unsupported DTLS client signature.",
        "Unsupported DTLS key signature.",
        "Unsupported H.264 RTP packetization type.",
        "Unsupported ICE role conflict with a selected or ICE-lite peer.",
        "Unsupported Opus RED mapping.",
        "Unsupported SCTP media section.",
        "Unsupported SCTP stream or message mode.",
        "Unsupported SDP media section.",
        "Unsupported SRTP key material.",
        "Video output queue exhausted; drain events before submitting another frame.",
        "Video requires baseline H.264, packetization-mode=1 and level <= 4.2.",
        "Video sending was not negotiated.",
        "Video transport is not connected.",
        "Waiting for H.264 SPS/PPS; request a keyframe.",
    ]
    package static func failureDescription(stage: String, error: Error) -> String {
        guard let rtc = error as? SwiftRTCError else { return "\(stage) (other)" }
        if safeRTCErrorLiterals.contains(rtc.message) { return "\(stage): \(rtc.message)" }
        if rtc.message.hasPrefix("Truncated transport packet at ") { return "\(stage) (truncatedPacket)" }
        return "\(stage) (otherRTC)"
    }
#if DEBUG
    func failForTesting(_ error: SwiftRTCError) async {
        await withCheckedContinuation { result in
            queue.async { self.stop(error: Self.failureDescription(stage: "RTC receive failed", error: error)); result.resume() }
        }
    }
    /// Moves the running call to a new socket at once.
    func replaceSocketForTesting() async {
        await withCheckedContinuation { result in
            queue.async {
                self.beginMigration(.socketFailed, "test: replace the socket")
                if self.migration.takeReplacement(now: Self.now()) { self.replaceSocket() }
                result.resume()
            }
        }
    }
    /// The host socket drops traffic both ways without an error, as when its
    /// interface goes away unannounced.
    func silenceSocketForTesting() async {
        await withCheckedContinuation { result in
            queue.async { self.silencedHostGeneration = self.hostSocketGeneration; result.resume() }
        }
    }
    func useMigrationPolicyForTesting(_ policy: RTCSocketMigration.Policy) async {
        await withCheckedContinuation { result in
            queue.async { self.migration.policy = policy; self.quietCheckAt = nil; self.schedule(); result.resume() }
        }
    }
#endif
    static func terminalCommandError(_ failure: String?) -> TransportError {
        failure.map(TransportError.failed) ?? .closed
    }
    private func stop(error: String?) {
        guard !stopped else { return }
        stopped = true
        terminalFailure = error
        pending = 0
        timer?.cancel(); timer = nil
        if let source = hostReadSource {
            hostSocketClosing = true; hostSocket = -1; hostReadSource = nil; source.cancel()
        }
        hostRoutes.removeAll()
        pathMonitor?.cancel(); pathMonitor = nil
        for connection in routes.values { connection.cancel() }
        routes.removeAll(); routeAddresses.removeAll(); registered.removeAll()
        videoBuffer.finish()
        if let error { continuation.yield(.failed(error)) }
        continuation.yield(.closed)
        continuation.finish()
    }
    deinit {
        timer?.cancel()
        pathMonitor?.cancel()
        hostReadSource?.cancel()
        for connection in routes.values { connection.cancel() }
        continuation.finish()
    }
}
#endif
