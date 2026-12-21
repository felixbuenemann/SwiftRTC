import Foundation

/// Socket-free custom Swift WebRTC engine. Its owner serializes calls and owns
/// Network.framework connections, audio converters and one deadline-driven timer.
final class RTCEngine {
    typealias Event = RTCSession.Event
    private struct Route {
        let address: Data
        let port: UInt16
        var transaction: Data
        var check: Data
        var nextCheck: UInt64
        var attempts: Int
        var nominating: Bool
        var sentAt: UInt64
    }
    private let identity: RTCIdentity
    private let ufrag: String, password: String
    private let tlsID: String
    private let tieBreaker: UInt64
    private var controlling = true
    private let ssrc: UInt32
    private let videoSSRC: UInt32
    private let videoEnabled: Bool
    private let allowsDirectPresentation: Bool
    private let allowsDirectCameraUpgrade: Bool
    private let dataChannelEnabled: Bool
    private let dataChannelOptional: Bool
    private let omitDTLSALPN: Bool
    private let channelLabel: String
    /// Written into the SDP, as the RTCP CNAME (lowercased) and as the certificate's name.
    let name: String
    private let maximumDatagramBytes: Int
    private let receiveVideoRTX: Bool
    private let h264Profile: H264Profile
    private let h264Level: UInt8?
    /// Offer choices for peers that need a smaller offer: a send-only camera, no Opus RED,
    /// no telephone events.
    private let receiveCamera: Bool, offerOpusRED: Bool, offerTelephoneEvents: Bool
    /// Off: audio is never repaired by NACK in either direction, nor is it offered or answered.
    private let audioNACK: Bool
    /// Nil unless the owner asked for `.peerFeedback` summaries.
    private var peerFeedback: RTCPeerFeedback?
    private var nextFeedback: UInt64 = 0, lastCameraFrameAt: UInt64?
    private let offerReducedSizeRTCP: Bool
    private let receiveOnlySharingVideo: Bool
    private let dataWireSSRC: UInt32?
    private var sharingSender: VideoSender?
    private let cameraSender: VideoSender
    private var cameraMID: String?
    private var localOfferMade = false
    private var answeredRemoteOffer = false
    private(set) var sharingMID: String?
    private var answeringMeetingOffer = false
    private var directPresentationSources = Set<UInt32>()
    private var previousDirectPresentation: RTCSDP.Video?
    private var sharingDescription: RTCSDP.Video? {
        guard sharingSender != nil else { return nil }
        return remote?.videos.first { $0.mid == sharingMID && $0.canSend }
    }
    var screenShareSendProfile: String? {
        guard let sharingDescription, updatedDirections[sharingDescription.mid]?.sends != false else { return nil }
        return sharingDescription.profileLevelID
    }

    var canOfferDirectPresentation: Bool {
        allowsDirectPresentation && hasDirectVideoTransport && screenShareReceiveMID == nil && (canSendAudio || canReceiveAudio)
    }

    var canOfferDirectCamera: Bool {
        allowsDirectCameraUpgrade && hasDirectVideoTransport && (canSendAudio || canReceiveAudio)
    }

    private var hasDirectVideoTransport: Bool {
        !answeringMeetingOffer && !receiveOnlySharingVideo && !dataChannelEnabled && outgoingSRTP != nil && selectedRoute != nil
    }

    private final class VideoSender {
        let ssrc: UInt32
        var index: UInt64
        var clock = RTCPSenderClock()
        var packets: UInt32 = 0
        var octets: UInt32 = 0
        var frames: UInt64 = 0
        let repairs = RTCVideoRepairCache()
        var lastPLI: UInt64?
        var headerExtensions: RTCSRTP.HeaderExtensions?
        init(ssrc: UInt32, index: UInt64) { self.ssrc = ssrc; self.index = index }
        var mediaHealth: RTCMediaHealth.Sender { .init(packets: packets, octets: octets, frames: frames) }
    }
    private let additionalReceiveVideoSections: Int
    private let extraVideoSSRCs: [UInt32]
    private var videoReceiverReports: UInt64 = 0
    private var incomingVideoRTPPackets: UInt64 = 0, incomingVideoAccessUnits: UInt64 = 0, videoPLISent: UInt64 = 0
    private var latestVideoFeedback: RTCPVideoFeedback?
    private var videoReceivers: [UInt32: (RTCH264Receiver, RTCSDP.Video)] = [:]
    private var nextVideoOrdinal: UInt64 = 0
    private var videoGenerations: [String: UInt64] = [:]
    private var videoRepairSourceOwners: [UInt32: (mid: String, primary: UInt32)] = [:]
    private var endedRemoteSources: [UInt32: UInt64] = [:]
    private static let cameraInactivityMilliseconds: UInt64 = 30_000
    private static let cameraReplacementSilenceMilliseconds: UInt64 = 5_000
    private var outgoingRED = OpusRED.SenderHistory()
    private var outboundLossEstimateQ8 = 0
    private var audioREDRecovered: UInt64 = 0, audioREDSent: UInt64 = 0
    private var incomingOpusChannels = RTCOpusPacketChannels()
    private var outgoingIndex: UInt64
    private var audioClock = RTCPSenderClock()
    private var packetCount: UInt32 = 0, octetCount: UInt32 = 0
    private struct QueuedTelephoneDigit {
        let code: UInt8
        let isCurrent: @Sendable () -> Bool
    }
    private var telephoneEvent: (tone: RTCTelephoneEvents.Tone, isCurrent: @Sendable () -> Bool)?
    private var pendingTelephoneDigits: [QueuedTelephoneDigit] = []
    private var nextTelephoneEventAt: UInt64 = 0
    private var telephoneEpoch: UInt64?
    private var audioTimestampOffset: UInt32 = 0
    private var remote: RTCSDP?
    private var localDescription: String?
    private var peerDescription: String?
    private var directionNegotiation: RTCDirectionNegotiation?
    private var updatedDirections: [String: RTCMediaDirection] = [:]
    private var canSendAudio: Bool {
        guard let remote else { return false }
        return updatedDirections[remote.audioMID]?.sends ?? remote.canSendAudio
    }
    private var canReceiveAudio: Bool {
        guard let remote else { return false }
        return updatedDirections[remote.audioMID]?.receives ?? remote.canReceiveAudio
    }
    var canSendTelephoneEvent: Bool {
        canSendAudio && outgoingSRTP != nil && selectedRoute != nil && remote?.sendTelephoneEvents.isEmpty == false
    }
    private var routes: [Int: Route] = [:]
    private var dtls: RTCDTLS?
    private var sctp: RTCSCTP?
    private var incomingSRTP: RTCSRTP?, outgoingSRTP: RTCSRTP?
    private var notifiedChannel = false
    private var lastConsent: UInt64 = 0, nextReport: UInt64 = 0
    private var latestRouteRTT: (roundTrip: UInt64, measuredAt: UInt64)?
    private var audioReceiver = RTCAudioReceiver()
    /// The owner times the audio's playout itself: see `RTCAudioReceiver.passThrough`.
    var audioPassThrough: Bool { get { audioReceiver.passThrough } set { audioReceiver.passThrough = newValue } }
    var audioRepairsEnabled: Bool { audioReceiver.nackEnabled }
    var simulatedAudioLoss: Bool { get { audioReceiver.simulatedLoss } set { audioReceiver.simulatedLoss = newValue } }
    var audioTimeline: [String] { audioReceiver.timelineSummary }
    private let repairCache = RTCAudioRepairCache()
    private(set) var selectedRoute: Int?
    private var events: [Event] = []
    private var eventBytes = 0
    private var stunPackets = 0, dtlsPackets = 0
    private var datagramsReceived: UInt64 = 0, authenticatedSTUNReceived: UInt64 = 0, rejectedRTP: UInt64 = 0
    private var rejectedAuthenticatedRTPByPayloadType = [UInt64](repeating: 0, count: 128)
    private var lastDatagram: UInt64?, lastAudio: UInt64?
    /// Bounded, value-free packet classification for interoperability diagnosis:
    /// direction, relative milliseconds, protocol class, message type and length.
    /// It never records addresses, credentials, transaction IDs or payload bytes.
    private var trace: [String] = [], traceBase: UInt64?, traceNow: UInt64 = 0
    @discardableResult private func note(_ direction: String, _ data: Data, now: UInt64? = nil) -> Int? {
        if let now { traceNow = now }
        guard trace.count < 64, !data.isEmpty else { return nil }
        if traceBase == nil { traceBase = traceNow }
        let index = trace.endIndex
        trace.append("\(direction)\(traceNow - (traceBase ?? traceNow)):\(Self.packetClass(data))/\(data.count)")
        return index
    }
    /// `S<type>` STUN (`e<code>` for an error response), `D<content type>` DTLS
    /// (`h<n>` handshake type, `a<level>.<description>` alert, `x` encrypted epoch),
    /// `R<type>` RTP/RTCP, `X<first byte>` anything else. For RTCP the compound
    /// headers are walked: a clean walk with nothing left is plaintext RTCP, and a
    /// plaintext BYE's known fixed reason is allowlisted; other text is redacted.
    static func packetClass(_ data: Data) -> String {
        let all = [UInt8](data)
        guard let first = all.first else { return "empty" }
        if first < 4, all.count >= 20 {
            var kind = "S" + String(UInt16(all[0]) << 8 | UInt16(all[1]), radix: 16)
            if all[0] == 1, all[1] == 0x11, let stun = try? RTCSTUN(data), let code = stun.value(0x0009), code.count >= 4 {
                kind += "e\(Int(code[code.startIndex + 2] & 7) * 100 + Int(code[code.startIndex + 3]))"
            }
            return kind
        }
        if (20...63).contains(first), all.count >= 14 {
            var kind = "D\(first)"
            let epoch = UInt16(all[3]) << 8 | UInt16(all[4])
            if epoch == 0, first == 22 { kind += "h\(all[13])" }
            if epoch == 0, first == 21, all.count >= 15 { kind += "a\(all[13]).\(all[14])" }
            if epoch != 0 { kind += "x" }
            return kind
        }
        guard first & 0xc0 == 0x80, all.count >= 2 else { return "X\(first)" }
        var kind = "R\(all[1])"
        guard (192...223).contains(all[1]) else { return kind }
        var offset = 0, parts: [String] = []
        while offset + 4 <= all.count, all[offset] & 0xc0 == 0x80, (192...223).contains(all[offset + 1]), parts.count < 16 {
            let size = (Int(all[offset + 2]) << 8 | Int(all[offset + 3])) * 4 + 4
            guard offset + size <= all.count else { break }
            parts.append("\(all[offset + 1])c\(all[offset] & 0x1f)")
            let reason = offset + 4 + Int(all[offset] & 0x1f) * 4
            if all[offset + 1] == 203, reason < offset + size, reason + 1 + Int(all[reason]) <= offset + size {
                let bytes = all[(reason + 1)..<(reason + 1 + Int(all[reason]))]
                // A peer can put arbitrary identifiers or credentials in this field.
                let text = bytes.elementsEqual("Session terminated".utf8) ? "Session terminated" : "redacted"
                parts.append("reason<" + text + ">")
            }
            offset += size
        }
        kind += "[" + parts.joined(separator: ",") + "]left\(all.count - offset)"
        return kind
    }
    private var nominatingRoute: Int?
    var negotiatedVideo: RTCSession.VideoNegotiation? {
        remote.map { answer in
            let outgoing = answer.videos.first { $0.mid == cameraMID && $0.canSend && updatedDirections[$0.mid]?.sends != false }
            return .init(canSend: outgoing != nil, canReceive: answer.videos.contains { $0.canReceive && updatedDirections[$0.mid]?.receives != false },
                         sendPayloadType: outgoing?.payloadType, sendProfileLevelID: outgoing?.profileLevelID,
                         sendMIDExtensionID: outgoing?.midExtension, sendNACK: outgoing?.nack ?? false,
                         sendPLI: outgoing?.pli ?? false)
        }
    }
    var screenShareReceiveMID: String? {
        guard let sharingMID, updatedDirections[sharingMID]?.receives != false,
              remote?.videos.contains(where: { $0.mid == sharingMID && $0.canReceive }) == true else { return nil }
        return sharingMID
    }
    var canReceiveCamera: Bool {
        remote?.videos.contains { $0.mid != sharingMID && $0.canReceive && updatedDirections[$0.mid]?.receives != false } == true
    }
    var remoteAudioPreferences: RTCSession.AudioPreferences? {
        remote.map { .init(inbandFEC: $0.audioFECPreferred, dtx: $0.audioDTXPreferred) }
    }
    var negotiatedSRTPKeyBits: Int? { dtls?.connected == true ? dtls!.srtpKeyLength * 8 : nil }

    func mediaHealth(now: UInt64) -> RTCMediaHealth {
        let measured = latestRouteRTT.flatMap { sample in
            selectedRoute != nil && now >= sample.measuredAt && now - sample.measuredAt <= 15_000
                ? sample.roundTrip : nil
        }
        let receivedVideo = videoReceivers.values.map { receiver, description in
            RTCMediaHealth.VideoReceiver(ssrc: receiver.ssrc, mid: description.mid, ordinal: receiver.ordinal,
                                         generation: videoGenerations[description.mid] ?? 0,
                                         payloadBytes: receiver.recovery.receivedPayloadBytes, frames: receiver.receivedFrames,
                                         reception: receiver.reception)
        }
        return .init(milliseconds: now, roundTripMilliseconds: measured,
                     audioSent: .init(packets: packetCount, octets: octetCount, frames: 0),
                     audioReceived: .init(expected: audioReceiver.expectedPackets, received: audioReceiver.receivedPackets,
                                          jitterMilliseconds: audioReceiver.jitterMilliseconds),
                     cameraSent: cameraSender.mediaHealth, screenSent: sharingSender?.mediaHealth,
                     videoReceived: receivedVideo)
    }
    var diagnostics: RTCSession.Diagnostics {
        let traceEntries = trace + [dtls?.negotiationSummary.map { "dtls<" + $0 + ">" }].compactMap { $0 }
        let packetTrace = traceEntries.joined(separator: " ")
        return .init(answerApplied: remote != nil, activeICEChecks: routes.count, selectedRoute: selectedRoute,
              datagramsReceived: datagramsReceived, stunDatagramsReceived: stunPackets,
              authenticatedSTUNReceived: authenticatedSTUNReceived, dtlsDatagramsReceived: dtlsPackets,
              dtlsStarted: dtls?.hasStarted ?? false, dtlsServerHelloReceived: dtls?.hasServerHello ?? false,
              dtlsCertificateReceived: dtls?.hasPeerCertificate ?? false, dtlsConnected: dtls?.connected ?? false,
              dataChannelReady: sctp?.channelReady ?? false, rejectedRTP: rejectedRTP,
              rejectedAuthenticatedRTPByPayloadType: rejectedAuthenticatedRTPByPayloadType.map { $0 },
              audioREDRecovered: audioREDRecovered, audioREDSent: audioREDSent,
              incomingOpusMonoPackets: incomingOpusChannels.mono, incomingOpusStereoPackets: incomingOpusChannels.stereo,
              incomingOpusInvalidPackets: incomingOpusChannels.invalid,
              videoReceiverReports: videoReceiverReports, videoFractionLost: latestVideoFeedback?.fractionLost,
              videoExtendedHighestSequence: latestVideoFeedback?.extendedHighestSequence,
              incomingRTPAuthenticated: incomingSRTP?.receiveStatistics.authenticated ?? 0,
              srtpRejectedPackets: incomingSRTP?.receiveStatistics.rejected ?? 0,
              srtpAuthenticationFailures: incomingSRTP?.receiveStatistics.authenticationFailures ?? 0,
              srtpReplayDrops: incomingSRTP?.receiveStatistics.replayDrops ?? 0,
              srtpMalformedPackets: incomingSRTP?.receiveStatistics.malformedPackets ?? 0,
              srtpSSRCBudgetDrops: incomingSRTP?.receiveStatistics.ssrcBudgetDrops ?? 0,
              incomingVideoRTPPackets: incomingVideoRTPPackets, incomingVideoAccessUnits: incomingVideoAccessUnits,
              currentVideoRecovery: videoReceivers.values.map { receiver, description in
                  let c = receiver.recovery
                  return .init(ordinal: receiver.ordinal, generation: videoGenerations[description.mid] ?? 0,
                               timeout: c.timeout, frameLimit: c.frameLimit, packetLimit: c.packetLimit,
                               marker: c.marker, reassembly: c.reassembly, sequenceReset: c.sequenceReset,
                               invalidEmptyPayload: c.invalidEmptyPayload, invalidOversizedPayload: c.invalidOversizedPayload,
                               maximumPayloadBytes: c.maximumPayloadBytes, receivedPayloadBytes: c.receivedPayloadBytes,
                               invalidPayload: c.invalidPayload, idr: c.idr, gapPackets: c.gapPackets, largeSequenceJumps: c.largeSequenceJumps,
                               nacks: c.nacks, rtx: c.rtx, plis: c.plis)
              }.sorted { $0.ordinal < $1.ordinal },
              h264DepacketizationFailures: videoReceivers.values.reduce(0) { $0 &+ $1.0.depacketizationFailures },
              h264DroppedFrames: videoReceivers.values.reduce(0) { $0 &+ UInt64($1.0.droppedFrames) },
              h264WaitingForKeyFrame: videoReceivers.values.filter { $0.0.isWaitingForKeyFrame }.count,
              videoPLISent: videoPLISent,
              incomingVideoPLIEnabledStreams: videoReceivers.values.filter { $0.0.pliEnabled }.count,
              incomingVideoNACKEnabledStreams: videoReceivers.values.filter { $0.0.nackEnabled }.count,
              packetTrace: packetTrace)
    }
    var diagnosticState: String {
        "answer=\(remote != nil),routes=\(routes.count),selected=\(selectedRoute != nil),stun=\(stunPackets),dtls=\(dtlsPackets),\(dtls?.diagnosticState ?? "no-dtls"),\(audioReceiver.diagnosticState)"
    }
    /// When the selected route last answered a consent check, and when any
    /// datagram last arrived from a registered route.
    var consentAt: UInt64? { selectedRoute == nil ? nil : lastConsent }
    var lastInboundAt: UInt64? { lastDatagram }
    var lastAudioAt: UInt64? { lastAudio }
    func health(now: UInt64) -> String {
        let age = selectedRoute == nil ? "none" : String(now >= lastConsent ? now - lastConsent : 0)
        let udpAge = lastDatagram.map { String(now >= $0 ? now - $0 : 0) } ?? "none"
        let audioAge = lastAudio.map { String(now >= $0 ? now - $0 : 0) } ?? "none"
        return "\(audioReceiver.diagnosticState),udpRx=\(datagramsReceived),rejectedRTP=\(rejectedRTP),udpAgeMs=\(udpAge),audioAgeMs=\(audioAge),consentAgeMs=\(age),rttMs=\(audioReceiver.roundTripMilliseconds)"
    }
    var nextDeadline: UInt64? {
        var earliest = dtls?.nextDeadline
        func include(_ time: UInt64?) {
            if let time { earliest = min(earliest ?? time, time) }
        }
        include(sctp?.nextDeadline)
        include(audioReceiver.nextDeadline)
        include(audioReceiver.contributorDeadline)
        include(telephoneEvent?.tone.deadline ?? (pendingTelephoneDigits.isEmpty ? nil : nextTelephoneEventAt))
        for route in routes.values { include(route.nextCheck) }
        for (receiver, _) in videoReceivers.values { include(receiver.nextDeadline) }
        if selectedRoute != nil { include(lastConsent + 30000) }
        if outgoingSRTP != nil { include(nextReport); if peerFeedback != nil { include(nextFeedback) } }
        return earliest
    }

    init(videoEnabled: Bool = false, name: String = "SwiftRTC", dataChannelEnabled: Bool = true, channelLabel: String = "events", maximumDatagramBytes: Int = 1200, omitDTLSALPN: Bool = false, additionalReceiveVideoSections: Int = 0, additionalSendReceiveVideoSections: Int = 0, receiveVideoRTX: Bool = false, receiveOnlySharingVideo: Bool = false, advertiseDataWireSSRC: Bool = false, reserveSharingSender: Bool = false, h264Profile: H264Profile = .baseline, h264Level: UInt8? = nil, receiveCamera: Bool = true, offerOpusRED: Bool = true, offerTelephoneEvents: Bool = true, audioNACK: Bool = true, summarizesPeerFeedback: Bool = false, offerReducedSizeRTCP: Bool = false, dataChannelOptional: Bool = false, allowsDirectPresentation: Bool = true, allowsDirectCameraUpgrade: Bool = true) throws {
        guard (0...19).contains(additionalReceiveVideoSections), (!receiveOnlySharingVideo || (videoEnabled && additionalReceiveVideoSections < 19)),
              (!advertiseDataWireSSRC || dataChannelEnabled), (!reserveSharingSender || receiveOnlySharingVideo), (0...5).contains(additionalSendReceiveVideoSections), additionalSendReceiveVideoSections <= additionalReceiveVideoSections, videoEnabled || additionalReceiveVideoSections == 0,
              (256...1450).contains(maximumDatagramBytes) else { throw SwiftRTCError("Invalid RTP datagram budget.") }
        guard Self.isValidName(name) else { throw SwiftRTCError("The name must be 1 to 32 ASCII letters, digits, - or _.") }
        guard (1...255).contains(channelLabel.utf8.count) else { throw SwiftRTCError("The data channel label must be 1 to 255 bytes.") }
        self.name = name
        self.receiveVideoRTX = receiveVideoRTX
        self.allowsDirectPresentation = allowsDirectPresentation
        self.allowsDirectCameraUpgrade = allowsDirectCameraUpgrade
        self.cameraMID = videoEnabled ? "1" : nil
        self.h264Profile = h264Profile
        self.h264Level = h264Level
        self.receiveCamera = receiveCamera; self.offerOpusRED = offerOpusRED; self.offerTelephoneEvents = offerTelephoneEvents; self.audioNACK = audioNACK
        peerFeedback = summarizesPeerFeedback ? RTCPeerFeedback() : nil
        self.offerReducedSizeRTCP = offerReducedSizeRTCP
        self.receiveOnlySharingVideo = receiveOnlySharingVideo
        self.additionalReceiveVideoSections = additionalReceiveVideoSections
        self.sharingMID = receiveOnlySharingVideo ? String(2 + additionalReceiveVideoSections) : nil
        self.videoEnabled = videoEnabled; self.dataChannelEnabled = dataChannelEnabled; self.omitDTLSALPN = omitDTLSALPN; self.channelLabel = channelLabel; self.maximumDatagramBytes = maximumDatagramBytes
        self.dataChannelOptional = dataChannelOptional
        identity = try RTCIdentity(name: name); ufrag = try RTCRandom.text(8); password = try RTCRandom.text(24); tlsID = UUID().uuidString.lowercased()
        var random = RTCReader(try RTCRandom.bytes(20))
        tieBreaker = try random.integer(8); ssrc = try random.u32() | 1; outgoingIndex = UInt64(try random.u16())
        videoSSRC = max(2, try random.u32() & ~1)
        cameraSender = VideoSender(ssrc: videoSSRC, index: UInt64(try random.u16()))
        var used: Set<UInt32> = [0, 1, ssrc, videoSSRC]
        var extras: [UInt32] = []
        var candidate = videoSSRC
        while extras.count < additionalSendReceiveVideoSections {
            candidate &+= 1
            if used.insert(candidate).inserted { extras.append(candidate) }
        }
        extraVideoSSRCs = extras
        if reserveSharingSender {
            repeat { candidate &+= 1 } while !used.insert(candidate).inserted
            var sequence = RTCReader(try RTCRandom.bytes(2))
            sharingSender = VideoSender(ssrc: candidate, index: UInt64(try sequence.u16()))
        } else { sharingSender = nil }
        if advertiseDataWireSSRC {
            repeat { candidate &+= 1 } while !used.insert(candidate).inserted
            dataWireSSRC = candidate
        } else { dataWireSSRC = nil }
    }
    func makeOffer() throws -> String {
        guard !answeredRemoteOffer else { throw SwiftRTCError("RTC negotiation is already in progress.") }
        let offer = try RTCSDP.offer(ufrag: ufrag, password: password, fingerprint: identity.fingerprint, ssrc: ssrc, videoSSRC: videoEnabled ? videoSSRC : nil, tlsID: tlsID, dataChannelEnabled: dataChannelEnabled, additionalReceiveVideoSections: additionalReceiveVideoSections, extraSendVideoSSRCs: extraVideoSSRCs, receiveVideoRTX: receiveVideoRTX, receiveOnlySharingVideo: receiveOnlySharingVideo, dataWireSSRC: dataWireSSRC, sharingSenderSSRC: sharingSender?.ssrc, h264Profile: h264Profile, h264Level: h264Level, offerReducedSizeRTCP: offerReducedSizeRTCP, name: name, receiveCamera: receiveCamera, offerOpusRED: offerOpusRED, offerAudioNACK: audioNACK, offerTelephoneEvents: offerTelephoneEvents)
        localDescription = offer
        localOfferMade = true
        return offer
    }

    func answerOffer(_ offer: String, meeting: Bool = false, wireMIDs: [String: String] = [:]) throws -> RTCSDP.OfferAnswer {
        guard remote == nil, !localOfferMade else { throw SwiftRTCError("RTC negotiation is already in progress.") }
        let options: RTCSDP.MeetingAnswerOptions? = meeting ? .init(cameraSections: 1 + additionalReceiveVideoSections,
            receiveSharing: receiveOnlySharingVideo, sharingSSRC: sharingSender?.ssrc, receiveRTX: receiveVideoRTX,
            dataChannel: dataChannelEnabled, dataWireSSRC: dataWireSSRC, reducedSizeRTCP: offerReducedSizeRTCP) : nil
        let answer = try RTCSDP.answer(to: offer, ufrag: ufrag, password: password, fingerprint: identity.fingerprint, audioNACK: audioNACK,
                                       audioSSRC: ssrc, videoSSRC: videoEnabled ? videoSSRC : nil, h264Profile: h264Profile, h264Level: h264Level,
                                       allowsDirectPresentation: allowsDirectPresentation,
                                       meeting: options, wireMIDs: wireMIDs, name: name)
        let peer = answer.remote
        dtls = try RTCDTLS(identity: identity, peerFingerprint: peer.fingerprint, omitALPN: omitDTLSALPN,
                           role: peer.setup == "active" ? .server : .client)
        // A full ICE answerer starts controlled. A full endpoint answering an
        // ICE-lite peer must nominate the candidate pair.
        controlling = peer.iceLite
        audioReceiver.nackEnabled = audioNACK && peer.audioNack
        cameraMID = answer.cameraMID
        sharingMID = answer.sharingMID
        answeringMeetingOffer = meeting
        remote = peer
        localDescription = answer.sdp
        peerDescription = offer
        answeredRemoteOffer = true
        return answer
    }
    func applyAnswer(_ answer: String) throws -> [RTCSDP.Candidate] {
        guard remote == nil else { throw SwiftRTCError("Swift engine already has an answer.") }
        let value = try RTCSDP(answer: answer, dataChannelOffered: dataChannelEnabled, receiveVideoRTX: receiveVideoRTX,
                               h264Profile: h264Profile, h264Level: h264Level, dataChannelOptional: dataChannelOptional)
        guard videoEnabled || value.videos.isEmpty else { throw SwiftRTCError("The answer added video that was not offered.") }
        audioReceiver.nackEnabled = audioNACK && value.audioNack
        dtls = try RTCDTLS(identity: identity, peerFingerprint: value.fingerprint, omitALPN: omitDTLSALPN,
                           role: value.setup == "active" ? .server : .client)
        remote = value
        peerDescription = answer
        return value.candidates
    }

    func retainGatheredLocalDescription(_ sdp: String) {
        localDescription = sdp
    }

    func makeDirectionOffer(holding: Bool) throws -> (id: UUID, sdp: String) {
        var state = try directionNegotiationState()
        let offer = try state.makeOffer(holding: holding)
        directionNegotiation = state
        return offer
    }

    func makeDirectPresentationOffer(sending: Bool) throws -> (id: UUID, sdp: String) {
        guard allowsDirectPresentation, hasDirectVideoTransport, !sending || canOfferDirectPresentation else {
            throw SwiftRTCError("Direct screen sharing is unavailable.")
        }
        if sending, sharingSender == nil {
            var random = RTCReader(try RTCRandom.bytes(6))
            var source = try random.u32()
            while source <= 1 || source == ssrc || source == videoSSRC { source &+= 1 }
            sharingSender = VideoSender(ssrc: source, index: UInt64(try random.u16()))
        }
        guard let sender = sharingSender else { throw SwiftRTCError("There is no direct presentation sender.") }
        return try makeDirectVideoOffer(.presentation, sending: sending, sender: sender)
    }

    func makeDirectCameraOffer(sending: Bool) throws -> (id: UUID, sdp: String) {
        guard allowsDirectCameraUpgrade, hasDirectVideoTransport, !sending || canOfferDirectCamera else {
            throw SwiftRTCError("Direct camera negotiation is unavailable.")
        }
        return try makeDirectVideoOffer(.camera, sending: sending, sender: cameraSender)
    }

    private func makeDirectVideoOffer(_ kind: RTCDirectionNegotiation.VideoKind, sending: Bool, sender: VideoSender)
        throws -> (id: UUID, sdp: String) {
        guard let remote else { throw SwiftRTCError("Direct video is unavailable.") }
        var state = try directionNegotiationState()
        let fingerprint = identity.fingerprint.map { String(format: "%02X", $0) }.joined(separator: ":")
        guard let payload = [RTCSDP.offeredVideoPT, 102, 103].first(where: {
            $0 != remote.opusPayloadType && $0 != remote.audioREDPayloadType
        }) else { throw SwiftRTCError("No direct video payload type is available.") }
        let profile = RTCSDP.h264ProfileLevelID(profile: h264Profile, level: h264Level)
        let midExtension = remote.videos.first { $0.mid == cameraMID }?.midExtension ?? 1
        let track = kind == .camera ? "camera" : "sharing"
        let offer = try state.makeVideoOffer(kind: kind, sending: sending, current: updatedDirections) { mid in
            [
                "m=video 9 UDP/TLS/RTP/SAVPF \(payload)", "c=IN IP4 0.0.0.0", "a=mid:" + mid,
                "a=label:" + kind.label, kind == .camera ? "a=sendrecv" : "a=sendonly", "a=rtcp-mux",
                "a=ice-ufrag:" + ufrag, "a=ice-pwd:" + password, "a=fingerprint:sha-256 " + fingerprint,
                "a=setup:actpass", "a=rtpmap:\(payload) H264/90000",
                "a=fmtp:\(payload) profile-level-id=\(profile);packetization-mode=1;level-asymmetry-allowed=1",
                "a=rtcp-fb:\(payload) nack", "a=rtcp-fb:\(payload) nack pli",
                "a=extmap:\(midExtension) urn:ietf:params:rtp-hdrext:sdes:mid",
                "a=ssrc:\(sender.ssrc) cname:\(name.lowercased())", "a=ssrc:\(sender.ssrc) msid:- \(track)", "a=msid:- \(track)"
            ]
        }
        directionNegotiation = state
        return offer
    }

    func cancelDirectionUpdate(id: UUID) {
        directionNegotiation?.cancelUpdate(id: id)
    }

    @discardableResult
    func applyDirectionAnswer(_ sdp: String, id: UUID) throws -> RTCMediaDirectionUpdate {
        guard var state = directionNegotiation else { throw SwiftRTCError("No media update is pending.") }
        let update = try state.applyAnswer(sdp, id: id) { kind, mid, offer in
            try self.readDirectVideoAnswer(sdp, kind: kind, mid: mid, offeredSection: offer)
        }
        directionNegotiation = state
        return applyDirectionsAndVideo(update.directions, video: update.video)
    }

    private func readDirectVideoAnswer(_ sdp: String, kind: RTCDirectionNegotiation.VideoKind,
                                       mid: String, offeredSection: [String]) throws -> RTCSDP.Video {
        guard let field = offeredSection[0].split(separator: " ").last, let payload = UInt8(field) else {
            throw SwiftRTCError("The direct video offer has no payload type.")
        }
        let answer = try RTCSDP(answer: sdp, dataChannelOffered: false, h264Profile: h264Profile, h264Level: h264Level,
                                receiveVideoPayloads: [mid: payload])
        guard let remote, answer.ufrag == remote.ufrag, answer.password == remote.password,
              answer.fingerprint == remote.fingerprint, answer.iceLite == remote.iceLite,
              Set(answer.candidates).isSubset(of: Set(remote.candidates)),
              let video = answer.videos.first(where: { $0.mid == mid }),
              kind == .camera || (video.canSend && !video.canReceive),
              offeredSection.contains("a=rtpmap:\(video.payloadType) H264/90000"),
              offeredSection.contains(where: {
                  $0.hasPrefix("a=fmtp:\(video.payloadType) profile-level-id=" + video.profileLevelID.prefix(4))
              }), let level = UInt8(video.profileLevelID.suffix(2), radix: 16), !video.canSend || level >= 31,
              video.midExtension.map({ offeredSection.contains("a=extmap:\($0) urn:ietf:params:rtp-hdrext:sdes:mid") }) ?? true else {
            throw SwiftRTCError("The video answer has no compatible H.264 mapping on the existing transport.")
        }
        return video
    }

    func prepareDirectionAnswer(_ sdp: String, holding: Bool, cameraSending: Bool? = nil) throws -> RTCPeerMediaAnswer {
        var state = try directionNegotiationState()
        let answer: RTCPeerMediaAnswer
        if hasDirectVideoTransport {
            var allowed: Set<RTCDirectionNegotiation.VideoKind> = []
            if allowsDirectPresentation { allowed.insert(.presentation) }
            if allowsDirectCameraUpgrade { allowed.insert(.camera) }
            answer = try state.prepareAnswer(sdp, holding: holding, cameraSending: cameraSending,
                                             allowedVideoChanges: allowed) { kind, mid, section, direction in
                try self.makeDirectVideoAnswer(sdp, kind: kind, mid: mid, section: section, direction: direction)
            }
        } else {
            answer = try state.prepareAnswer(sdp, holding: holding, cameraSending: cameraSending)
        }
        directionNegotiation = state
        return answer
    }

    private func makeDirectVideoAnswer(_ offer: String, kind: RTCDirectionNegotiation.VideoKind,
                                       mid: String, section: [String], direction: RTCMediaDirection) throws
        -> (section: [String], video: RTCSDP.Video?) {
        let fields = section[0].split(separator: " ").map(String.init)
        guard fields.count >= 4, let remote else { throw SwiftRTCError("Invalid direct video media section.") }
        guard direction != .inactive, kind == .camera || direction.sends else {
            let rejected = [fields[0], "0", fields[2], fields[3]].joined(separator: " ")
            return ([rejected, "c=IN IP4 0.0.0.0", "a=mid:" + mid, "a=inactive"], nil)
        }
        let acceptsCamera = videoEnabled || cameraMID != nil || kind == .camera
        let answer = try RTCSDP.answer(to: offer, ufrag: ufrag, password: password, fingerprint: identity.fingerprint, audioNACK: audioNACK,
                                       audioSSRC: ssrc, videoSSRC: acceptsCamera ? videoSSRC : nil, h264Profile: h264Profile, h264Level: h264Level, name: name)
        let peer = answer.remote
        let selectedMID = kind == .camera ? answer.cameraMID : answer.sharingMID
        guard selectedMID == mid, peer.ufrag == remote.ufrag, peer.password == remote.password,
              peer.fingerprint == remote.fingerprint, peer.iceLite == remote.iceLite,
              Set(peer.candidates).isSubset(of: Set(remote.candidates)),
              let video = peer.videos.first(where: { $0.mid == mid }),
              kind == .camera || (video.canReceive && !video.canSend),
              !remote.isIncomingOpus(payloadType: video.receivePayloadType),
              remote.receiveREDPayloadType != video.receivePayloadType,
              !remote.receiveRTXPayloadTypes.contains(video.receivePayloadType),
              let local = try RTCSDP.splitSections(answer.sdp).media.first(where: { $0.contains("a=mid:" + mid) }) else {
            throw SwiftRTCError("No compatible H.264 video on the existing transport.")
        }
        guard audioReceiver.ssrc.map({ !video.claimsSource($0) }) ?? true,
              !videoReceivers.contains(where: { $0.value.1.mid != mid && video.claimsSource($0.key) }) else {
            throw SwiftRTCError("The video update conflicts with an existing media source.")
        }
        return (local, video)
    }

    @discardableResult
    func commitDirectionAnswer(id: UUID) throws -> RTCMediaDirectionUpdate {
        guard let update = try directionNegotiation?.commitAnswer(id: id) else {
            throw SwiftRTCError("No media update is pending.")
        }
        return applyDirectionsAndVideo(update.directions, video: update.video)
    }

    private func applyDirectionsAndVideo(_ directions: [String: RTCMediaDirection],
                                         video: RTCDirectionNegotiation.VideoUpdate?) -> RTCMediaDirectionUpdate {
        let previous = screenShareReceiveMID
        let receivedCamera = canReceiveCamera
        let sentCamera = negotiatedVideo?.canSend == true
        if let video {
            switch video.kind {
            case .camera:
                cameraMID = video.mid
                cameraSender.headerExtensions = nil
            case .presentation:
                sharingMID = video.mid
                if video.video != nil { previousDirectPresentation = remote?.videos.first { $0.mid == video.mid } }
                sharingSender?.headerExtensions = nil
            }
            // Retain a stopped track's routing so its late packets can be dropped.
            if let mapping = video.video { remote?.setDirectVideo(mapping) }
        }
        updateDirections(directions)
        let next = screenShareReceiveMID
        let receivesCamera = canReceiveCamera
        let sendsCamera = negotiatedVideo?.canSend == true
        let presentationChanged = video?.kind == .presentation || previous != next
        var resets: [RTCMediaDirectionUpdate.VideoReset] = []
        if let mid = sharingMID, presentationChanged {
            resets.append(.init(mid: mid, generation: retireIncomingVideo(mid: mid, preservingReplay: true)))
        }
        if let mid = cameraMID, video?.kind == .camera || receivedCamera != receivesCamera {
            resets.append(.init(mid: mid, generation: retireIncomingVideo(mid: mid, preservingReplay: true)))
        }
        return .init(audioInactive: !canSendAudio && !canReceiveAudio, cameraSending: sendsCamera,
                     cameraChanged: video?.kind == .camera || receivedCamera != receivesCamera || sentCamera != sendsCamera,
                     presentationMID: next,
                     presentationSource: screenShareSendProfile == nil ? nil : sharingSender?.ssrc,
                     videoResets: resets, presentationChanged: presentationChanged)
    }

    private func directionNegotiationState() throws -> RTCDirectionNegotiation {
        if let directionNegotiation { return directionNegotiation }
        guard incomingSRTP != nil, let localDescription, let peerDescription, let remote else {
            throw SwiftRTCError("The media session must be connected before updating its directions.")
        }
        return try RTCDirectionNegotiation(local: localDescription, peer: peerDescription, audioMID: remote.audioMID,
                                           cameraMID: cameraMID, presentationMID: sharingMID)
    }

    private func updateDirections(_ directions: [String: RTCMediaDirection]) {
        updatedDirections = directions
        let receiveAudio = canReceiveAudio
        let sendAudio = canSendAudio
        if !sendAudio {
            telephoneEvent = nil
            pendingTelephoneDigits.removeAll()
        }
        if !receiveAudio { audioReceiver.suspendPlayout() }
        if !sendAudio {
            outgoingRED = OpusRED.SenderHistory()
            repairCache.discardPackets()
        }
        // Drop queued frames and feedback for suspended tracks. Preserve the
        // authenticated RTP replay windows and sender indices across resume.
        videoReceivers = videoReceivers.filter { directions[$0.value.1.mid]?.receives != false }
        let cameraSuspended = cameraMID.flatMap { directions[$0] }?.sends == false
        let sharingSuspended = sharingMID.flatMap { directions[$0] }?.sends == false
        if cameraSuspended { cameraSender.repairs.discardPackets() }
        if sharingSuspended { sharingSender?.repairs.discardPackets() }
        events.removeAll { event in
            switch event {
            case .opus(let packet, _) where !receiveAudio, .opusPacket(let packet, _, _) where !receiveAudio:
                eventBytes -= packet.count
                return true
            case .opusLost(_, _, let recovery) where !receiveAudio:
                eventBytes -= recovery?.count ?? 0
                return true
            case .opusGap, .audioContributors: return !receiveAudio
            case .opusRemoteLoss: return !sendAudio
            case .keyFrameRequested: return cameraSuspended
            case .screenShareKeyFrameRequested: return sharingSuspended
            case .h264(let unit, _, let mid, _, _) where directions[mid]?.receives == false:
                eventBytes -= unit.nalUnits.reduce(0) { $0 + $1.count }
                return true
            case .datagram(_, let packet) where packet.count >= 12:
                let source = packet.withUnsafeBytes { bytes -> UInt32? in
                    guard bytes[0] & 0xc0 == 0x80, !(192...223).contains(bytes[1]) else { return nil }
                    return (UInt32(bytes[8]) << 24) | (UInt32(bytes[9]) << 16) | (UInt32(bytes[10]) << 8) | UInt32(bytes[11])
                }
                guard let source,
                      (source == ssrc && !sendAudio) || (source == videoSSRC && cameraSuspended) ||
                      (source == sharingSender?.ssrc && sharingSuspended) else { return false }
                eventBytes -= packet.count
                return true
            default: return false
            }
        }
    }
    func addRoute(id: Int, remoteAddress: Data, port: UInt16, now: UInt64) throws {
        traceNow = now
        guard selectedRoute == nil, nominatingRoute == nil, routes.count < 32,
              [4,16].contains(remoteAddress.count), port > 0, let remote else { return }
        let transaction = try RTCRandom.bytes(12)
        let check = try RTCSTUN.bindingRequest(transaction: transaction, localUfrag: ufrag, remoteUfrag: remote.ufrag,
            remotePassword: remote.password, tieBreaker: tieBreaker, nominate: false, isControlling: controlling)
        routes[id] = Route(address: remoteAddress, port: port, transaction: transaction, check: check,
            nextCheck: now + 500, attempts: 1, nominating: false, sentAt: now)
        try emit(.datagram(route: id, check))
    }
    func removeRoute(_ id: Int, reason: String? = nil) throws {
        routes.removeValue(forKey: id)
        if selectedRoute == id { throw SwiftRTCError(reason ?? "Swift voice transport lost its network route.", isNetworkFailure: true) }
    }
    /// Revalidate the same logical service peer after its socket or path
    /// changes. Keep DTLS, SRTP counters and SCTP state intact. Only the
    /// controlling agent may nominate the pair again.
    func checkConsent(now: UInt64) throws {
        guard let id = selectedRoute, var route = routes[id], let remote else { return }
        route.transaction = try RTCRandom.bytes(12)
        route.check = try RTCSTUN.bindingRequest(transaction: route.transaction,
            localUfrag: ufrag, remoteUfrag: remote.ufrag, remotePassword: remote.password,
            tieBreaker: tieBreaker, nominate: controlling, isControlling: controlling)
        route.sentAt = now; route.nextCheck = now + 5000
        routes[id] = route
        try emit(.datagram(route: id, route.check))
    }
    func takeEvents() -> [Event] {
        let pending = events
        events = []
        eventBytes = 0
        return pending
    }
    private func emit(_ event: Event) throws {
        let size: Int
        switch event {
        case .datagram(_, let data), .text(let data), .binary(let data), .opus(let data, _), .opusPacket(let data, _, _): size = data.count
        case .opusLost(_, _, let recovery): size = recovery?.count ?? 0
        case .peerFeedback(let text): size = text.utf8.count
        case .h264(let unit, _, _, _, _): size = unit.nalUnits.reduce(0) { $0 + $1.count }
        case .audioContributors(let sources): size = sources.count * MemoryLayout<UInt32>.size
        case .connected, .channelReady, .channelUnavailable, .keyFrameRequested, .screenShareKeyFrameRequested,
             .opusGap, .opusRemoteLoss, .remoteAudioEnded, .remoteVideoEnded: size = 0
        }
        guard events.count < 4096, eventBytes + size <= 4_194_304 else { throw SwiftRTCError("Swift WebRTC output queue exhausted.") }
        if case .datagram(_, let data) = event { note("s", data) }
        events.append(event); eventBytes += size
    }
    func tick(now: UInt64) throws {
        traceNow = now
        if selectedRoute != nil, now >= lastConsent + 30000 { throw SwiftRTCError("ICE consent expired.", isNetworkFailure: true) }
        for id in Array(routes.keys) {
            guard var route = routes[id], now >= route.nextCheck, let remote else { continue }
            if selectedRoute == id {
                route.transaction = try RTCRandom.bytes(12)
                // Keep the authenticated ICE attributes on maintenance checks;
                // some ICE-lite peers reject a bare USERNAME-only request.
                route.check = try RTCSTUN.bindingRequest(transaction: route.transaction,
                    localUfrag: ufrag, remoteUfrag: remote.ufrag, remotePassword: remote.password,
                    tieBreaker: tieBreaker, nominate: false, isControlling: controlling)
                route.nextCheck = now + 5000
            } else {
                guard route.attempts < 7 else { routes.removeValue(forKey: id); continue }
                route.attempts += 1; route.nextCheck = now + min(4000, UInt64(500) << (route.attempts - 1))
            }
            route.sentAt = now; routes[id] = route; try emit(.datagram(route: id, route.check))
        }
        try dtls?.tick(now: now)
        do { try sctp?.tick(now: now) } catch { try abandonDataChannel(error) }
        try tickTelephoneEvents(now: now)
        if let incomingSRTP, now >= nextReport {
            try retireIdleCameras(using: incomingSRTP, now: now)
            try sendReport(now: now)
            nextReport = now + 5000
        }
        if outgoingSRTP != nil, now >= nextFeedback, peerFeedback != nil {
            let active = lastCameraFrameAt.map { now - $0 <= 10_000 } == true
            if let line = peerFeedback!.summary(now: now, videoOctets: cameraSender.octets, videoActive: active) { try emit(.peerFeedback(line)) }
            nextFeedback = now + 10_000
        }
        try drain(now: now)
    }
    func receive(_ input: Data, route id: Int, now: UInt64) throws {
        let data = Data(input)
        guard !data.isEmpty, data.count <= RTCSRTP.maximumIncomingDatagramBytes, let remote else { return }
        guard let route = routes[id] else { note("o", data, now: now); return }
        datagramsReceived += 1; lastDatagram = now
        let traceIndex = note("r", data, now: now)
        if data[0] < 4 {
            stunPackets += 1
            guard let stun = try? RTCSTUN(data) else { return }
            if stun.type == 1, stun.authenticated(password: password),
               stun.value(0x0006) == Data("\(ufrag):\(remote.ufrag)".utf8) {
                authenticatedSTUNReceived += 1
                if let traceIndex { trace[traceIndex] += "+a" }
                // RFC 8445 role conflict processing is required for full ICE peers.
                let peerControlling = stun.value(0x802a), peerControlled = stun.value(0x8029)
                guard (peerControlling == nil) != (peerControlled == nil),
                      let role = peerControlling ?? peerControlled, role.count == 8,
                      stun.value(0x0024)?.count == 4 else { return }
                var roleReader = RTCReader(role); let peerTie = try roleReader.integer(8)
                if (controlling && peerControlling != nil) || (!controlling && peerControlled != nil) {
                    let shouldSwitch = controlling ? peerTie >= tieBreaker : tieBreaker >= peerTie
                    if shouldSwitch { try switchRole(now: now) }
                    else {
                        let error = try RTCSTUN.encode(type: 0x0111, transaction: stun.transaction,
                            attributes: [.init(0x0009, Data([0,0,4,87]) + Data("Role Conflict".utf8))], password: password)
                        try emit(.datagram(route: id, error)); return
                    }
                }
                let response = try RTCSTUN.bindingResponse(transaction: stun.transaction, address: route.address, port: route.port, password: password)
                try emit(.datagram(route: id, response))
                if !controlling, stun.value(0x0025) != nil, selectedRoute == nil { try selectRoute(id, now: now) }
            }
            if stun.type == 0x0101, stun.transaction == route.transaction, stun.authenticated(password: remote.password) {
                authenticatedSTUNReceived += 1
                if let traceIndex { trace[traceIndex] += "+a" }
                audioReceiver.roundTripMilliseconds = min(250, max(1, now - route.sentAt))
                if selectedRoute == nil, controlling {
                    if !route.nominating {
                        // RFC 8445 regular nomination: validate the pair first,
                        // then nominate it in a separate authenticated transaction.
                        var chosen = route
                        chosen.transaction = try RTCRandom.bytes(12)
                        chosen.check = try RTCSTUN.bindingRequest(transaction: chosen.transaction,
                            localUfrag: ufrag, remoteUfrag: remote.ufrag, remotePassword: remote.password,
                            tieBreaker: tieBreaker, nominate: true, isControlling: controlling)
                        chosen.nominating = true; chosen.attempts = 1; chosen.nextCheck = now + 500; chosen.sentAt = now
                        nominatingRoute = id; routes = [id: chosen]
                        try emit(.datagram(route: id, chosen.check))
                    } else {
                        try selectRoute(id, now: now)
                    }
                } else if selectedRoute == id { lastConsent = now }
                if selectedRoute == id { latestRouteRTT = (now - route.sentAt, now) }
            }
            if stun.type == 0x0111, selectedRoute == nil, stun.transaction == route.transaction,
               stun.authenticated(password: remote.password), stun.value(0x0009)?.prefix(4) == Data([0,0,4,87]) {
                try switchRole(now: now)
            }
        } else if selectedRoute == id {
            if (20...63).contains(data[0]) { dtlsPackets += 1; try dtls?.receive(data, now: now) }
            else if data[0] & 0xc0 == 0x80, data.count > 1, let incomingSRTP {
                if (192...223).contains(data[1]) {
                    try receiveMediaRTCP(data, using: incomingSRTP, now: now)
                } else { try receiveMediaRTP(data, using: incomingSRTP, now: now) }
            }
        }
        try drain(now: now)
    }
    /// Selected-route RTP authentication and dispatch, isolated from DTLS/RTCP.
    /// The histogram observes only parsed packets returned by SRTP, never its failures.
    func receiveMediaRTP(_ data: Data, using context: RTCSRTP, now: UInt64) throws {
        guard let remote else { return }
        if let packet = try? context.unprotectAudio(data) {
            if let discardUntil = endedRemoteSources[packet.ssrc] {
                if now < discardUntil {
                    context.retireRTP(ssrc: packet.ssrc)
                    return
                }
                endedRemoteSources[packet.ssrc] = nil
            }
            if remote.isIncomingOpus(payloadType: packet.payloadType) {
                guard canReceiveAudio else { return }
                incomingOpusChannels.observe(packet.payload)
                lastAudio = now; audioReceiver.push(packet, now: now)
            } else if packet.payloadType == remote.receiveREDPayloadType {
                guard canReceiveAudio else { return }
                guard let red = OpusRED.decode(packet.payload, opusPT: remote.receiveOpusPayloadType) else {
                    rejectedRTP += 1
                    rejectPayload(packet.payloadType)
                    return
                }
                if let previous = red.previous, let offset = red.timestampOffset, packet.sequence > 0,
                   let info = OpusPacketInfo(previous), info.samples == Int(offset),
                   audioReceiver.acceptsREDRecovery(sequence: packet.sequence - 1, source: packet.ssrc) {
                    let repaired = RTCSRTP.Audio(payload: previous, timestamp: packet.timestamp &- UInt32(offset),
                        sequence: packet.sequence - 1, ssrc: packet.ssrc, payloadType: remote.receiveOpusPayloadType)
                    if audioReceiver.push(repaired, now: now, recoveredRED: true) { audioREDRecovered &+= 1 }
                }
                incomingOpusChannels.observe(red.primary)
                let primary = RTCSRTP.Audio(payload: red.primary, timestamp: packet.timestamp, sequence: packet.sequence,
                    ssrc: packet.ssrc, payloadType: remote.receiveOpusPayloadType, contributingSources: packet.contributingSources)
                lastAudio = now; audioReceiver.push(primary, now: now)
            } else if let format = remote.receiveTelephoneEvents.first(where: { $0.payloadType == packet.payloadType }) {
                if canReceiveAudio, format.accepts(packet.payload) { audioReceiver.noteTelephoneEvent(packet, now: now) }
            } else if cameraMID != nil || videoEnabled || (allowsDirectPresentation && sharingMID != nil) {
                if try receiveVideo(packet, now: now, authenticatedBy: context) == false { rejectPayload(packet.payloadType) }
            } else { rejectedRTP += 1; rejectPayload(packet.payloadType) }
        } else { rejectedRTP += 1 }
    }
    private func rejectPayload(_ type: UInt8) {
        // SRTP parsing guarantees a seven-bit PT. The fixed bank is never shared
        // with snapshots: map copies it only at diagnostic sampling time.
        rejectedAuthenticatedRTPByPayloadType[Int(type)] &+= 1
    }
    private func selectRoute(_ id: Int, now: UInt64) throws {
        guard selectedRoute == nil, var route = routes[id] else { return }
        selectedRoute = id; nominatingRoute = nil; lastConsent = now
        route.nextCheck = now + 5000; routes = [id: route]
        try dtls?.start(now: now)
    }
    private func switchRole(now: UInt64) throws {
        guard selectedRoute == nil, let remote, !remote.iceLite else { throw SwiftRTCError("Unsupported ICE role conflict with a selected or ICE-lite peer.") }
        controlling.toggle(); nominatingRoute = nil
        for id in Array(routes.keys) {
            guard var route = routes[id] else { continue }
            route.transaction = try RTCRandom.bytes(12); route.nominating = false; route.attempts = 1; route.sentAt = now; route.nextCheck = now + 500
            route.check = try RTCSTUN.bindingRequest(transaction: route.transaction, localUfrag: ufrag,
                remoteUfrag: remote.ufrag, remotePassword: remote.password, tieBreaker: tieBreaker,
                nominate: false, isControlling: controlling)
            routes[id] = route; try emit(.datagram(route: id, route.check))
        }
    }
    @discardableResult
    func sendOpus(_ data: Data, timestamp: UInt64, now: UInt64, sourceID: UUID? = nil) throws -> Bool {
        guard let outgoingSRTP, let selectedRoute, let remote, canSendAudio else { return false }
        guard data.count + 28 <= maximumDatagramBytes else { throw SwiftRTCError("Opus packet exceeds the RTP datagram budget.") }
        let sourceTimestamp = UInt32(truncatingIfNeeded: timestamp)
        if let telephoneEpoch {
            let elapsed = now >= telephoneEpoch ? now - telephoneEpoch : 0
            audioTimestampOffset = UInt32(truncatingIfNeeded: elapsed) &* 48 &- sourceTimestamp
            self.telephoneEpoch = nil
        }
        let rtpTimestamp = sourceTimestamp &+ audioTimestampOffset
        var payload = data, payloadType = remote.opusPayloadType
        let red = outgoingRED.encode(data, timestamp: rtpTimestamp, sourceID: sourceID,
            enabled: remote.audioREDPayloadType != nil && outboundLossEstimateQ8 >= 5 * 256,
            opusPT: remote.opusPayloadType, budget: maximumDatagramBytes - 28)
        if let redPT = remote.audioREDPayloadType, let encoded = red {
            payload = encoded; payloadType = redPT; audioREDSent &+= 1
        }
        let packet = try outgoingSRTP.protectAudio(payload: payload, payloadType: payloadType, ssrc: ssrc,
            timestamp: rtpTimestamp, index: outgoingIndex)
        outgoingIndex += 1
        if audioNACK, remote.audioNack { repairCache.remember(index: UInt16(truncatingIfNeeded: outgoingIndex - 1), packet: packet, now: now) }
        packetCount &+= 1; octetCount &+= UInt32(payload.count)
        try emit(.datagram(route: selectedRoute, packet))
        audioClock.observe(timestamp: rtpTimestamp, now: now)
        try tick(now: now)
        return true
    }

    func sendTelephoneDigits(_ digits: [Character], now: UInt64, isCurrent: @escaping @Sendable () -> Bool) throws {
        guard isCurrent() else { throw CancellationError() }
        guard !digits.isEmpty, digits.count + pendingTelephoneDigits.count <= 12 else {
            throw SwiftRTCError("Wait for the queued dial pad tones to finish.")
        }
        let codes = digits.compactMap(RTCTelephoneEvents.code)
        guard canSendTelephoneEvent, let remote, digits.count == codes.count,
              codes.allSatisfy({ code in remote.sendTelephoneEvents.contains { $0.accepts(code) } }) else {
            throw SwiftRTCError("The other endpoint did not accept the requested dial pad tones.")
        }
        pendingTelephoneDigits += codes.map { QueuedTelephoneDigit(code: $0, isCurrent: isCurrent) }
        try tickTelephoneEvents(now: now)
    }

    private func tickTelephoneEvents(now: UInt64) throws {
        guard telephoneEvent != nil || !pendingTelephoneDigits.isEmpty else { return }
        guard canSendTelephoneEvent, let outgoingSRTP, let selectedRoute, let remote else {
            telephoneEvent = nil
            pendingTelephoneDigits.removeAll()
            return
        }
        if telephoneEvent?.isCurrent() == false { telephoneEvent = nil }
        if telephoneEvent == nil, now >= nextTelephoneEventAt {
            pendingTelephoneDigits.removeAll { !$0.isCurrent() }
            if !pendingTelephoneDigits.isEmpty {
                let digit = pendingTelephoneDigits.removeFirst()
                let code = digit.code
                guard let format = remote.sendTelephoneEvents.first(where: { $0.accepts(code) }) else { return }
                let timestamp: UInt32
                if let current = audioClock.timestamp(now: now, ticksPerMillisecond: 48) {
                    timestamp = current
                } else {
                    let epoch = telephoneEpoch ?? now
                    telephoneEpoch = epoch
                    timestamp = UInt32(truncatingIfNeeded: now >= epoch ? now - epoch : 0) &* 48
                }
                telephoneEvent = (.init(event: code, format: format, timestamp: timestamp, now: now), digit.isCurrent)
            }
        }
        guard var event = telephoneEvent, event.isCurrent(), let update = event.tone.next(now: now) else { return }
        let packet = try outgoingSRTP.protectAudio(payload: update.payload, payloadType: event.tone.format.payloadType, ssrc: ssrc,
            timestamp: event.tone.timestamp, index: outgoingIndex, marker: update.marker)
        outgoingIndex += 1
        packetCount &+= 1; octetCount &+= UInt32(update.payload.count)
        try emit(.datagram(route: selectedRoute, packet))
        telephoneEvent = event.tone.finished ? nil : event
        if event.tone.finished { nextTelephoneEventAt = now + 70 }
    }
    func sendH264(_ unit: H264AccessUnit, now: UInt64) throws {
        if let cameraMID, updatedDirections[cameraMID]?.sends == false { return }
        guard let description = remote?.videos.first(where: { $0.mid == cameraMID && $0.canSend }) else { throw SwiftRTCError("Video sending was not negotiated.") }
        try sendVideo(unit, description: description, sender: cameraSender, now: now)
        lastCameraFrameAt = now
    }

    func sendScreenShare(_ unit: H264AccessUnit, now: UInt64) throws {
        guard let sender = sharingSender, let description = sharingDescription else {
            throw SwiftRTCError("Screen-share sending was not negotiated.")
        }
        guard updatedDirections[description.mid]?.sends != false else { return }
        try sendVideo(unit, description: description, sender: sender, now: now)
    }

    private func sendVideo(_ unit: H264AccessUnit, description: RTCSDP.Video, sender: VideoSender, now: UInt64) throws {
        guard let outgoingSRTP, let selectedRoute else { throw SwiftRTCError("Video transport is not connected.") }
        // The negotiated MID stays fixed for each sender's lifetime.
        if sender.headerExtensions == nil, let id = description.midExtension {
            sender.headerExtensions = try RTCSRTP.HeaderExtensions([id: Data(description.mid.utf8)])
        }
        let extensions = sender.headerExtensions
        let extensionBytes = extensions?.count ?? 0
        let payloads = try H264Packetizer.packetize(unit, maximumPayloadBytes: min(1400, maximumDatagramBytes - 12 - 16 - extensionBytes))
        // Admit a whole frame before consuming SRTP indices or emitting its first packet.
        let wireBytes = payloads.reduce(0) { $0 + $1.data.count + 28 + extensionBytes }
        guard events.count + payloads.count <= 4096, eventBytes + wireBytes <= 4_194_304, sender.index + UInt64(payloads.count) < UInt64(1) << 48 else { throw SwiftRTCError("Video output queue exhausted; drain events before submitting another frame.") }
        for payload in payloads {
            let packet = try outgoingSRTP.protectAudio(payload: payload.data, payloadType: description.payloadType,
                ssrc: sender.ssrc, timestamp: unit.timestamp, index: sender.index, marker: payload.marker, extensions: extensions)
            if description.nack { sender.repairs.remember(sequence: UInt16(truncatingIfNeeded: sender.index), packet: packet, now: now) }
            sender.index += 1; sender.packets &+= 1; sender.octets &+= UInt32(payload.data.count)
            try emit(.datagram(route: selectedRoute, packet))
        }
        sender.frames &+= 1
        sender.clock.observe(timestamp: unit.timestamp, now: now)
    }
    @discardableResult func receiveVideo(_ packet: RTCSRTP.Audio, now: UInt64, authenticatedBy context: RTCSRTP? = nil) throws -> Bool {
        guard let remote else { return false }
        if remote.receiveRTXPayloadTypes.contains(packet.payloadType) {
            if !updatedDirections.isEmpty, !remote.videos.contains(where: {
                $0.receiveRTXPayloadType == packet.payloadType && updatedDirections[$0.mid]?.receives != false
            }) { return true }
            guard let repaired = RTCVideoRTX.recover(packet, videos: remote.videos, receivers: videoReceivers),
                  let (receiver, description) = videoReceivers[repaired.ssrc] else { rejectedRTP += 1; return false }
            guard updatedDirections[description.mid]?.receives != false else { return true }
            videoRepairSourceOwners[packet.ssrc] = (description.mid, repaired.ssrc)
            receiver.recordRTX()
            incomingVideoRTPPackets &+= 1
            receiver.push(repaired, now: now)
            return true
        }
        let current = videoReceivers[packet.ssrc]
        guard let description = remote.incomingVideo(for: packet, boundVideo: current?.1) else { rejectedRTP += 1; return false }
        guard updatedDirections[description.mid]?.receives != false else { return true }
        if current == nil {
            if description.mid != sharingMID {
                // A new source can be early or retired presentation RTP.
                if directPresentationSources.contains(packet.ssrc)
                    || previousDirectPresentation?.identifiesVideo(packet) == true
                    || directionNegotiation?.pendingVideo?.identifiesVideo(packet) == true { return true }
            } else if !answeringMeetingOffer && !receiveOnlySharingVideo {
                if directPresentationSources.count >= 64 && !directPresentationSources.contains(packet.ssrc) {
                    directPresentationSources.removeFirst()
                }
                directPresentationSources.insert(packet.ssrc)
            }
            if let context, description.mid != sharingMID, !packet.payload.isEmpty,
               packet.payload.count <= RTCSRTP.maximumIncomingRTPPayloadBytes,
               now >= Self.cameraReplacementSilenceMilliseconds {
                let before = now - Self.cameraReplacementSilenceMilliseconds
                let older = videoReceivers.values.compactMap { receiver, active -> UInt32? in
                    guard active.mid == description.mid, let lastPacket = receiver.lastActivityAt, lastPacket <= before else { return nil }
                    return receiver.ssrc
                }
                for source in older { try retireVideoSource(source, using: context, suppressLateAt: now) }
            }
            guard RTCVideoReceiveCapacity.acceptsNewSource(count: videoReceivers.count,
                hasPresentation: description.mid == sharingMID || videoReceivers.values.contains { $0.1.mid == sharingMID })
            else { rejectedRTP += 1; return false }
            nextVideoOrdinal &+= 1
            videoReceivers[packet.ssrc] = (RTCH264Receiver(ssrc: packet.ssrc, video: description, ordinal: nextVideoOrdinal), description)
        }
        guard let (receiver, existing) = videoReceivers[packet.ssrc], existing.mid == description.mid,
              existing.payloadType == description.payloadType else { rejectedRTP += 1; return false }
        incomingVideoRTPPackets &+= 1
        receiver.push(packet, now: now)
        return true
    }
    func retireIncomingVideo(mid: String, preservingReplay: Bool = false) -> UInt64 {
        let generation = (videoGenerations[mid] ?? 0) &+ 1
        videoGenerations[mid] = generation
        let sources = videoReceivers.filter { $0.value.1.mid == mid }.map(\.key)
        for source in sources {
            videoReceivers.removeValue(forKey: source)
            if !preservingReplay { incomingSRTP?.retireRTP(ssrc: source) }
        }
        for source in videoRepairSourceOwners.keys.filter({ videoRepairSourceOwners[$0]?.mid == mid }) {
            videoRepairSourceOwners[source] = nil
            if !preservingReplay { incomingSRTP?.retireRTP(ssrc: source) }
        }
        events.removeAll { event in
            guard case .h264(let unit, _, let queuedMID, _, _) = event, queuedMID == mid else { return false }
            eventBytes -= unit.nalUnits.reduce(0) { $0 + $1.count }
            return true
        }
        return generation
    }
    func requestKeyFrame(ssrc: UInt32, now: UInt64) throws {
        guard let (receiver, _) = videoReceivers[ssrc] else { return }
        receiver.requestKeyFrame(); try drain(now: now)
    }
    private func sendVideoFeedback(type: UInt8, format: UInt8, mediaSSRC: UInt32, sequences: [UInt16] = []) throws {
        guard let selectedRoute, let outgoingSRTP else { return }
        var feedback = Data([0x80 | format, type]); feedback.rtc16(UInt16(2 + sequences.count))
        feedback.rtc32(ssrc); feedback.rtc32(mediaSSRC)
        for sequence in sequences { feedback.rtc16(sequence); feedback.rtc16(0) }
        var compound = Data([0x80, 201]); compound.rtc16(1); compound.rtc32(ssrc)
        compound.append(sourceDescription()); compound.append(feedback)
        try emit(.datagram(route: selectedRoute, outgoingSRTP.protectControl(compound)))
        if type == 206 && format == 1 { videoPLISent &+= 1; videoReceivers[mediaSSRC]?.0.recordPLI() }
    }
    func sendJSON(_ data: Data, now: UInt64) throws {
        guard dataChannelEnabled else { throw SwiftRTCError("The RTC data channel was not negotiated.") }
        guard let remote else { throw SwiftRTCError("The Swift event channel is not ready.") }
        guard remote.sctpPort != nil else { throw SwiftRTCError("The RTC data channel was not negotiated.") }
        guard let sctp else { throw SwiftRTCError("The Swift event channel is not ready.") }
        try sctp.sendJSON(data, now: now); try drain(now: now)
    }
    func sendBinary(_ data: Data, now: UInt64) throws {
        guard dataChannelEnabled, remote?.sctpPort != nil else { throw SwiftRTCError("The RTC data channel was not negotiated.") }
        guard let sctp else { throw SwiftRTCError("The Swift event channel is not ready.") }
        try sctp.sendBinary(data, now: now); try drain(now: now)
    }
    var incomingSRTPSourceLimit: Int {
        guard let remote else { return RTCSRTP.defaultActiveSources }
        let capacity = screenShareReceiveMID == nil ? RTCVideoReceiveCapacity.cameras : RTCVideoReceiveCapacity.withPresentation
        let negotiatedVideoSources = remote.videos.lazy.filter(\.canReceive).prefix(capacity).reduce(0) { count, video in
            count + (video.receiveRTXPayloadType == nil ? 1 : 2)
        }
        // Leave room for the conference audio mix and an auxiliary audio source.
        return max(RTCSRTP.defaultActiveSources, negotiatedVideoSources + 2)
    }

    private func drain(now: UInt64) throws {
        if let contributors = audioReceiver.updateContributors(now: now) { try emit(.audioContributors(contributors)) }
        guard let dtls, let remote else { return }
        if dtls.connected, outgoingSRTP == nil {
            guard let material = dtls.keyingMaterial else { throw SwiftRTCError("Missing SRTP exporter.") }
            let key = dtls.srtpKeyLength
            // RFC 5764 exporter order is client key, server key, client salt,
            // server salt, independent of which role this endpoint selected.
            let outgoingKey = dtls.role == .client ? 0 : key
            let incomingKey = dtls.role == .client ? key : 0
            let outgoingSalt = 2 * key + (dtls.role == .client ? 0 : 12)
            let incomingSalt = 2 * key + (dtls.role == .client ? 12 : 0)
            outgoingSRTP = try RTCSRTP(masterKey: material.subdata(in: outgoingKey..<(outgoingKey + key)), masterSalt: material.subdata(in: outgoingSalt..<(outgoingSalt + 12)))
            incomingSRTP = try RTCSRTP(masterKey: material.subdata(in: incomingKey..<(incomingKey + key)),
                masterSalt: material.subdata(in: incomingSalt..<(incomingSalt + 12)), maximumActiveSources: incomingSRTPSourceLimit)
            if let port = remote.sctpPort {
                do {
                    let association = try RTCSCTP(remotePort: port, channelLabel: channelLabel, maximumMessageSize: remote.maximumMessageSize)
                    try association.start(now: now)
                    sctp = association
                } catch { try abandonDataChannel(error) }
            } else if dataChannelEnabled && dataChannelOptional { try emit(.channelUnavailable) }
            nextReport = now + 5000
            try emit(.connected)
        }
        let applicationData = dtls.takeApplicationData()
        if let sctp {
            do {
                for application in applicationData { try sctp.receive(application, now: now) }
            } catch { try abandonDataChannel(error) }
        }
        if let sctp {
            if sctp.channelReady, !notifiedChannel { notifiedChannel = true; try emit(.channelReady) }
            for message in sctp.takeMessages() {
                switch message { case .text(let data): try emit(.text(data)); case .binary(let data): try emit(.binary(data)) }
            }
            for application in sctp.takeOutput() { try dtls.sendApplication(application) }
            if sctp.closed { try abandonDataChannel(SwiftRTCError("The Swift event channel closed.")) }
        }
        if let selectedRoute { for packet in dtls.takeOutput() { try emit(.datagram(route: selectedRoute, packet)) } }
        let nacks = audioReceiver.takeNacks(now: now)
        if !nacks.isEmpty, let selectedRoute, let outgoingSRTP, let mediaSSRC = audioReceiver.ssrc {
            var nack = Data([0x81,205]); nack.rtc16(UInt16(2 + nacks.count))
            nack.rtc32(ssrc); nack.rtc32(mediaSSRC)
            for sequence in nacks { nack.rtc16(sequence); nack.rtc16(0) }
            // A compound RR + SDES precedes feedback (RFC 3550/4585).
            var rr = Data([0x80,201]); rr.rtc16(1); rr.rtc32(ssrc)
            rr.append(sourceDescription()); rr.append(nack)
            try emit(.datagram(route: selectedRoute, outgoingSRTP.protectControl(rr)))
        }
        for frame in audioReceiver.takeReady(now: now) {
            if audioReceiver.passThrough {
                try emit(.opusPacket(frame.payload, timestamp: frame.timestamp, sequence: frame.mediaSequence)); continue
            }
            if frame.lost { try emit(.opusLost(timestamp: frame.timestamp, frameSamples: frame.duration, recovery: frame.recovery)); continue }
            if frame.missingPackets > 0 { try emit(.opusGap(missingPackets: frame.missingPackets, frameSamples: frame.missingFrameSamples)) }
            try emit(.opus(frame.payload, timestamp: frame.timestamp))
        }
        for (receiver, description) in videoReceivers.values {
            guard let deadline = receiver.nextDeadline, deadline <= now else { continue }
            for unit in receiver.takeReady(now: now) {
                try emit(.h264(unit, ssrc: receiver.ssrc, mid: description.mid, generation: videoGenerations[description.mid] ?? 0, ordinal: receiver.ordinal))
                incomingVideoAccessUnits &+= 1
            }
            let videoNacks = receiver.takeNacks(now: now)
            if !videoNacks.isEmpty { try sendVideoFeedback(type: 205, format: 1, mediaSSRC: receiver.ssrc, sequences: videoNacks) }
            if receiver.takePLI(now: now) { try sendVideoFeedback(type: 206, format: 1, mediaSSRC: receiver.ssrc) }
        }
    }

    private func abandonDataChannel(_ error: any Error) throws {
        guard dataChannelOptional else { throw error }
        sctp = nil
        try emit(.channelUnavailable)
    }
    func receiveMediaRTCP(_ data: Data, using context: RTCSRTP, now: UInt64) throws {
        guard let plain = try? context.unprotectControl(data) else { return }
        try receiveControl(plain, now: now, authenticatedBy: context)
    }

    private func retireIdleCameras(using context: RTCSRTP, now: UInt64) throws {
        guard now >= Self.cameraInactivityMilliseconds else { return }
        let before = now - Self.cameraInactivityMilliseconds
        let idle = videoReceivers.values.compactMap { receiver, description -> UInt32? in
            // Presentations can pause their RTP for a static shared image.
            guard description.mid != sharingMID, let lastPacket = receiver.lastActivityAt, lastPacket <= before else { return nil }
            return receiver.ssrc
        }
        for source in idle { try retireVideoSource(source, using: context) }
    }

    private func retireAudioSource(_ ssrc: UInt32, using context: RTCSRTP, now: UInt64) throws {
        retireRemoteReplayState(ssrc, using: context, suppressLateAt: now)
        let replacement = RTCAudioReceiver()
        replacement.passThrough = audioReceiver.passThrough
        replacement.simulatedLoss = audioReceiver.simulatedLoss
        replacement.nackEnabled = audioReceiver.nackEnabled
        replacement.roundTripMilliseconds = audioReceiver.roundTripMilliseconds
        audioReceiver = replacement
        lastAudio = nil
        try emit(.remoteAudioEnded)
        try emit(.audioContributors([]))
    }

    private func retireVideoSource(_ ssrc: UInt32, using context: RTCSRTP, suppressLateAt now: UInt64? = nil) throws {
        if let (receiver, description) = videoReceivers.removeValue(forKey: ssrc) {
            for repair in videoRepairSourceOwners.keys.filter({ videoRepairSourceOwners[$0]?.primary == ssrc }) {
                videoRepairSourceOwners[repair] = nil
                retireRemoteReplayState(repair, using: context, suppressLateAt: now)
            }
            retireRemoteReplayState(ssrc, using: context, suppressLateAt: now)
            events.removeAll { event in
                guard case .h264(let unit, let source, _, _, let ordinal) = event,
                      source == ssrc, ordinal == receiver.ordinal else { return false }
                eventBytes -= unit.nalUnits.reduce(0) { $0 + $1.count }
                return true
            }
            try emit(.remoteVideoEnded(ssrc: ssrc, mid: description.mid, ordinal: receiver.ordinal))
        } else if videoRepairSourceOwners.removeValue(forKey: ssrc) != nil {
            retireRemoteReplayState(ssrc, using: context, suppressLateAt: now)
        }
    }

    private func retireRemoteReplayState(_ ssrc: UInt32, using context: RTCSRTP, suppressLateAt now: UInt64?) {
        context.retireRTP(ssrc: ssrc)
        context.retireRTCP(ssrc: ssrc)
        // A stopped or superseded source can still have RTP in flight. Idle
        // expiry, by contrast, must allow the next fresh packet to resume.
        guard let now else { return }
        if endedRemoteSources.count >= 64 {
            endedRemoteSources = endedRemoteSources.filter { $0.value > now }
            if let oldest = endedRemoteSources.min(by: { $0.value < $1.value }), endedRemoteSources.count >= 64 {
                endedRemoteSources[oldest.key] = nil
            }
        }
        endedRemoteSources[ssrc] = now + 2_000
    }

    private static func goodbyeSources(flags: UInt8, bodyData: Data, isLastPacket: Bool) -> [UInt32]? {
        var payload = bodyData
        if flags & 0x20 != 0 {
            guard isLastPacket, let padding = payload.last, padding > 0, padding % 4 == 0, padding <= payload.count
            else { return nil }
            payload = payload.dropLast(Int(padding))
        }
        let count = Int(flags & 31)
        guard count > 0, payload.count >= count * 4 else { return nil }
        var body = RTCReader(payload)
        guard let sources = try? (0..<count).map({ _ in try body.u32() }) else { return nil }
        if body.remaining > 0 {
            guard let reasonLength = try? body.u8(), (try? body.takeView(Int(reasonLength))) != nil,
                  body.remaining == (4 - (Int(reasonLength) + 1) % 4) % 4,
                  payload.suffix(body.remaining).allSatisfy({ $0 == 0 }) else { return nil }
        }
        return sources
    }

    // Accepts a single authenticated packet as well as compound RTCP.
    func receiveControl(_ data: Data, now: UInt64, authenticatedBy context: RTCSRTP? = nil) throws {
        var reader = RTCReader(data)
        while reader.remaining >= 4 {
            let flags = try reader.u8(), type = try reader.u8(), count = (Int(try reader.u16()) + 1) * 4
            guard flags >> 6 == 2, count >= 4, count - 4 <= reader.remaining else { return }
            let bodyData = try reader.take(count - 4)
            if type == 203 {
                guard let context, let sources = Self.goodbyeSources(flags: flags, bodyData: bodyData, isLastPacket: reader.remaining == 0)
                else { continue }
                for source in sources {
                    if source == audioReceiver.ssrc { try retireAudioSource(source, using: context, now: now) }
                    else { try retireVideoSource(source, using: context, suppressLateAt: now) }
                }
                continue
            }
            if cameraSender.packets > 0,
               let feedback = RTCPVideoFeedback.parse(type: type, reportCount: Int(flags & 31), body: bodyData, videoSSRC: videoSSRC) {
                videoReceiverReports &+= 1
                latestVideoFeedback = feedback
            }
            if canSendAudio,
               let fraction = RTCPAudioLoss.fraction(type: type, reportCount: Int(flags & 31), body: bodyData, audioSSRC: ssrc) {
                let observed = min(50, (Int(fraction) * 100 + 128) / 256)
                outboundLossEstimateQ8 = (outboundLossEstimateQ8 * 3 + observed * 256 + 2) / 4
                try emit(.opusRemoteLoss(fraction: fraction))
            }
            peerFeedback?.observe(type: type, reportCount: Int(flags & 31), body: bodyData, audioSSRC: ssrc,
                                  videoSSRC: cameraSender.packets > 0 ? videoSSRC : nil)
            var body = RTCReader(bodyData)
            if type == 200, body.remaining >= 24 {
                let source = try body.u32(), ntpSeconds = try body.u32(), fraction = try body.u32()
                if source == audioReceiver.ssrc {
                    audioReceiver.senderReport(ntpMiddle: (ntpSeconds << 16) | (fraction >> 16), now: now)
                }
                videoReceivers[source]?.0.senderReport(ntpMiddle: (ntpSeconds << 16) | (fraction >> 16), now: now)
            } else if type == 206, flags & 31 == 1, body.remaining == 8 {
                _ = try body.u32()
                let target = try body.u32()
                if target == videoSSRC { peerFeedback?.countPLI() }
                if target == videoSSRC, cameraMID.flatMap({ updatedDirections[$0] })?.sends != false,
                   cameraSender.lastPLI.map({ now >= $0 + 250 }) ?? true {
                    cameraSender.lastPLI = now
                    try emit(.keyFrameRequested)
                } else if let sender = sharingSender, target == sender.ssrc, let sharingDescription,
                          updatedDirections[sharingDescription.mid]?.sends != false,
                          sender.lastPLI.map({ now >= $0 + 250 }) ?? true {
                    sender.lastPLI = now
                    try emit(.screenShareKeyFrameRequested)
                }
            } else if type == 205, flags & 31 == 1, body.remaining >= 8 {
                _ = try body.u32(); let mediaSSRC = try body.u32()
                let videoSender: VideoSender?
                if mediaSSRC == videoSSRC, cameraMID.flatMap({ updatedDirections[$0] })?.sends != false {
                    videoSender = cameraSender
                } else if sharingSender?.ssrc == mediaSSRC, let sharingDescription, updatedDirections[sharingDescription.mid]?.sends != false {
                    videoSender = sharingSender
                } else { videoSender = nil }
                let canRepairAudio = mediaSSRC == ssrc && canSendAudio && audioNACK && remote?.audioNack == true
                guard videoSender != nil || canRepairAudio else { continue }
                var indices: [UInt16] = []
                while body.remaining >= 4, indices.count < 32 {
                    let pid = try body.u16(), mask = try body.u16(); indices.append(pid)
                    for bit in 0..<16 where mask & (1 << bit) != 0 { indices.append(pid &+ UInt16(bit + 1)) }
                }
                if videoSender === cameraSender { peerFeedback?.countNACKs(indices.count) }
                if let selectedRoute {
                    for packet in (videoSender?.repairs.repairs(indices, now: now) ?? repairCache.repairs(indices, now: now)) { try emit(.datagram(route: selectedRoute, packet)) }
                }
            }
        }
    }
    private func sourceDescription(source: UInt32? = nil) -> Data {
        Self.sourceDescription(source: source ?? ssrc, cname: name.lowercased())
    }
    /// One RTCP SDES chunk with the CNAME, zero-padded to a 32-bit boundary (RFC 3550 6.5).
    static func sourceDescription(source: UInt32, cname: String) -> Data {
        let text = Data(cname.utf8)
        var chunk = Data(); chunk.rtc32(source)
        chunk.append(contentsOf: [1, UInt8(text.count)]); chunk.append(text)
        chunk.append(Data(repeating: 0, count: 4 - chunk.count % 4))
        var sdes = Data([0x81, 202]); sdes.rtc16(UInt16(chunk.count / 4)); sdes.append(chunk)
        return sdes
    }
    /// The name goes into the SDP, the RTCP CNAME and the certificate.
    static func isValidName(_ name: String) -> Bool {
        (1...32).contains(name.utf8.count) && name.utf8.allSatisfy { $0 < 128 && (Character(UnicodeScalar($0)).isLetter || Character(UnicodeScalar($0)).isNumber || $0 == 45 || $0 == 95) }
    }
    private func sendReport(now: UInt64) throws {
        guard let outgoingSRTP, let selectedRoute else { return }
        var receptions = videoReceivers.values.compactMap { $0.0.reportBlock(now: now) }
        if let audio = audioReceiver.reportBlock(now: now) { receptions.insert(audio, at: 0) }
        // `now` is the same monotonic instant used by both RTP clock projections.
        // Date.now supplies the matching report-time wall clock, never the last
        // packet's timestamp paired with a later NTP instant.
        let ntp = Date.now.timeIntervalSince1970 + 2_208_988_800
        let ntpSeconds = UInt32(truncatingIfNeeded: UInt64(ntp))
        let ntpFraction = UInt32((ntp - floor(ntp)) * 4_294_967_296)
        var report: Data
        if let info = audioClock.senderInfo(now: now, ticksPerMillisecond: 48,
                                            ntpSeconds: ntpSeconds, ntpFraction: ntpFraction,
                                            packetCount: packetCount, octetCount: octetCount) {
            report = Data([0x80 | UInt8(receptions.count), 200]); report.rtc16(UInt16(6 + 6 * receptions.count)); report.rtc32(ssrc)
            report.append(info)
        } else {
            // Until the first audio packet there is no sender clock to report.
            report = Data([0x80 | UInt8(receptions.count), 201]); report.rtc16(UInt16(1 + 6 * receptions.count)); report.rtc32(ssrc)
        }
        for reception in receptions { report.append(reception) }
        report.append(sourceDescription())
        try emit(.datagram(route: selectedRoute, outgoingSRTP.protectControl(report)))
        for sender in [cameraSender, sharingSender].compactMap({ $0 }) {
            guard let info = sender.clock.senderInfo(now: now, ticksPerMillisecond: 90,
                ntpSeconds: ntpSeconds, ntpFraction: ntpFraction, packetCount: sender.packets, octetCount: sender.octets) else { continue }
            var video = Data([0x80, 200])
            video.rtc16(6)
            video.rtc32(sender.ssrc)
            video.append(info)
            video.append(sourceDescription(source: sender.ssrc))
            try emit(.datagram(route: selectedRoute, outgoingSRTP.protectControl(video)))
        }
    }
}


/// Projects an RTP sender clock to an RTCP report instant. `now` is a
/// monotonic millisecond clock; the caller supplies the corresponding wall
/// clock separately. Submission time approximates the capture sampling instant.
struct RTCPSenderClock {
    private var anchor: (timestamp: UInt32, monotonicMilliseconds: UInt64)?
    mutating func observe(timestamp: UInt32, now: UInt64) {
        anchor = (timestamp, now)
    }
    func timestamp(now: UInt64, ticksPerMillisecond: UInt32) -> UInt32? {
        guard let anchor else { return nil }
        let elapsed = now >= anchor.monotonicMilliseconds ? now - anchor.monotonicMilliseconds : 0
        return anchor.timestamp &+ UInt32(truncatingIfNeeded: elapsed) &* ticksPerMillisecond
    }
    func senderInfo(now: UInt64, ticksPerMillisecond: UInt32, ntpSeconds: UInt32, ntpFraction: UInt32,
                    packetCount: UInt32, octetCount: UInt32) -> Data? {
        guard let timestamp = timestamp(now: now, ticksPerMillisecond: ticksPerMillisecond) else { return nil }
        var info = Data(); info.rtc32(ntpSeconds); info.rtc32(ntpFraction)
        info.rtc32(timestamp); info.rtc32(packetCount); info.rtc32(octetCount)
        return info
    }
}

/// Validates a negotiated RTX packet against an already-bound primary stream.
/// No SSRC is learned from an RTX packet alone.
enum RTCVideoRTX {
    static func recover(_ packet: RTCSRTP.Audio, videos: [RTCSDP.Video], receivers: [UInt32: (RTCH264Receiver, RTCSDP.Video)]) -> RTCSRTP.Audio? {
        guard packet.payload.count >= 3 else { return nil }
        let bytes = [UInt8](packet.payload.prefix(2))
        let original = UInt16(bytes[0]) << 8 | UInt16(bytes[1])
        var matches: [(UInt32, RTCH264Receiver, RTCSDP.Video)] = []
        for video in videos where video.canReceive && video.receiveRTXPayloadType == packet.payloadType {
            if let id = video.midExtension, let mid = packet.extensions[id], !video.matchesPacketMID(mid) { continue }
            if let range = video.receiveSSRCs, !range.contains(packet.ssrc) { continue }
            if let primary = video.fidPairs[packet.ssrc] {
                if let (receiver, existing) = receivers[primary], existing.mid == video.mid { matches.append((primary, receiver, video)) }
            } else if video.fidPairs.isEmpty, let range = video.receiveSSRCs,
                      let id = video.midExtension, let mid = packet.extensions[id], video.matchesPacketMID(mid) {
                for (primary, (receiver, existing)) in receivers where primary != packet.ssrc && range.contains(primary) && existing.mid == video.mid {
                    matches.append((primary, receiver, video))
                }
            }
        }
        guard matches.count == 1, let (primary, receiver, video) = matches.first,
              let sequence = receiver.missingSequence(original, timestamp: packet.timestamp) else { return nil }
        return RTCSRTP.Audio(payload: Data(packet.payload.dropFirst(2)), timestamp: packet.timestamp,
            sequence: sequence, ssrc: primary, payloadType: video.receivePayloadType, marker: packet.marker, extensions: packet.extensions)
    }
}
