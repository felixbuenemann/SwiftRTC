import Foundation

/// Socket-free transport. Serialize all calls on one executor, drain events after each call,
/// and schedule tick at nextDeadline using a monotonic millisecond clock.
/// Network.framework, device capture, rendering, and application signaling belong to its owner.
public final class RTCSession {
    public struct Configuration: Sendable {
        public var videoEnabled: Bool
        public var allowsDirectPresentation: Bool
        public var allowsDirectCameraUpgrade: Bool
        public var dataChannelEnabled: Bool
        public var dataChannelOptional: Bool
        /// Written into the SDP (`s=`), as the RTCP CNAME and stream IDs (lowercased) and as the
        /// DTLS certificate's common name: 1 to 32 ASCII letters, digits, `-` or `_`.
        public var name: String
        /// The data channel's label, 1 to 255 bytes. Some peers expect a particular one.
        public var channelLabel: String
        public var maximumDatagramBytes: Int
        /// Diagnostic compatibility option; default offers the "webrtc" ALPN.
        public var omitDTLSALPN: Bool
        public var receiveVideoRTX: Bool
        public var h264Profile: H264Profile
        public var offerReducedSizeRTCP: Bool
        public var receiveOnlySharingVideo: Bool
        public var reserveSharingSender: Bool
        public var advertiseDataWireSSRC: Bool
        public var additionalReceiveVideoSections: Int
        public var additionalSendReceiveVideoSections: Int
        /// Hand every received Opus packet on as it arrives, as `.opusPacket`, for the
        /// owner's own jitter buffer. Off, the transport times the playout itself.
        public var audioPassThrough = false
        /// The H.264 level to offer, such as 0x33 for 5.1; the answer may then use up to that
        /// level. Nil offers Teamz's validated limits: level 3.1 with explicit frame size and rate.
        public var h264Level: UInt8?
        /// Offer the camera section as send-only, for peers that never send video.
        public var receiveCamera = true
        /// Offer RFC 2198 redundant Opus (RED) and RFC 4733 telephone events.
        public var offerOpusRED = true
        public var offerTelephoneEvents = true
        /// Repair lost audio by NACK and retransmission. Off, audio NACK is neither offered nor
        /// answered, and no audio repair is requested or sent. A retransmission takes a round trip,
        /// so it often arrives too late for a short jitter buffer.
        public var audioNACK = true
        /// Emit `.peerFeedback` lines summarising the peer's receiver reports, NACKs and PLIs.
        public var summarizesPeerFeedback = false
        /// Test only: drop 10 of every 100 received audio packets, as a lossy network would.
        public var simulatesAudioLoss = false
        public init(videoEnabled: Bool = true, name: String = "SwiftRTC", dataChannelEnabled: Bool = true, channelLabel: String = "events", maximumDatagramBytes: Int = 1200, omitDTLSALPN: Bool = false, additionalReceiveVideoSections: Int = 0, additionalSendReceiveVideoSections: Int = 0, receiveVideoRTX: Bool = false, receiveOnlySharingVideo: Bool = false, advertiseDataWireSSRC: Bool = false, reserveSharingSender: Bool = false, h264Profile: H264Profile = .baseline, offerReducedSizeRTCP: Bool = false, dataChannelOptional: Bool = false, allowsDirectPresentation: Bool = true, allowsDirectCameraUpgrade: Bool = true) {
            self.allowsDirectPresentation = allowsDirectPresentation
            self.allowsDirectCameraUpgrade = allowsDirectCameraUpgrade
            self.receiveVideoRTX = receiveVideoRTX
            self.h264Profile = h264Profile
            self.offerReducedSizeRTCP = offerReducedSizeRTCP
            self.receiveOnlySharingVideo = receiveOnlySharingVideo
            self.reserveSharingSender = reserveSharingSender
            self.advertiseDataWireSSRC = advertiseDataWireSSRC
            self.additionalReceiveVideoSections = additionalReceiveVideoSections
            self.additionalSendReceiveVideoSections = additionalSendReceiveVideoSections
            self.videoEnabled = videoEnabled; self.dataChannelEnabled = dataChannelEnabled; self.channelLabel = channelLabel; self.maximumDatagramBytes = maximumDatagramBytes; self.omitDTLSALPN = omitDTLSALPN
            self.dataChannelOptional = dataChannelOptional
            self.name = name
        }
    }
    public struct Candidate: Sendable, Equatable {
        public let host: String
        public let port: UInt16
        public let priority: UInt32
    }
    /// Counters and milestones contain no SDP, addresses, fingerprints, or keys.
    public struct AudioPreferences: Sendable, Equatable {
        /// The remote receiver requests FEC and DTX, respectively; missing parameters mean false.
        public let inbandFEC: Bool
        public let dtx: Bool
    }
    public struct VideoNegotiation: Sendable, Equatable {
        /// Directions are from the local endpoint's perspective.
        public let canSend: Bool
        public let canReceive: Bool
        /// Protocol-only details of the selected outbound H.264 mapping.
        public let sendPayloadType: UInt8?
        public let sendProfileLevelID: String?
        public let sendMIDExtensionID: UInt8?
        public let sendNACK: Bool
        public let sendPLI: Bool
    }
    /// Counts for one currently active receiver; removed on retirement.
    public struct VideoRecoveryCounters: Sendable {
        public let ordinal: UInt64, generation: UInt64
        public let timeout: UInt64, frameLimit: UInt64, packetLimit: UInt64
        public let marker: UInt64, reassembly: UInt64, sequenceReset: UInt64
        /// Length classification before assembly; counts retain the current receiver lifetime.
        public let invalidEmptyPayload: UInt64, invalidOversizedPayload: UInt64
        /// Largest authenticated payload observed, including length-rejected packets.
        public let maximumPayloadBytes: Int
        /// Valid-length primary and recovered RTX payload, before reassembly and without RTP overhead.
        public let receivedPayloadBytes: UInt64
        public let invalidPayload: UInt64, idr: UInt64, gapPackets: UInt64, largeSequenceJumps: UInt64
        public let nacks: UInt64, rtx: UInt64, plis: UInt64
    }
    public struct Diagnostics: Sendable {
        public let answerApplied: Bool
        public let activeICEChecks: Int
        public let selectedRoute: Int?
        public let datagramsReceived: UInt64
        public let stunDatagramsReceived: Int
        public let authenticatedSTUNReceived: UInt64
        public let dtlsDatagramsReceived: Int
        public let dtlsStarted: Bool
        public let dtlsServerHelloReceived: Bool
        public let dtlsCertificateReceived: Bool
        public let dtlsConnected: Bool
        public let dataChannelReady: Bool
        /// Legacy aggregate: includes both SRTP failures and parsed routing rejections.
        public let rejectedRTP: UInt64
        /// Exactly 128 counters indexed by seven-bit RTP payload type. Counts only
        /// authenticated, parsed packets rejected by media dispatch, not SRTP errors
        /// or payloads accepted by a receiver but later dropped/invalid at playout.
        public let rejectedAuthenticatedRTPByPayloadType: [UInt64]
        public let audioREDRecovered: UInt64
        public let audioREDSent: UInt64
        /// Authenticated incoming primary Opus payloads, before jitter-buffer delivery.
        /// RED primary is counted once; redundant copies and SRTP replays are excluded.
        /// Channels describe the packet TOC, not SDP, capture/playback, or stereo quality.
        public let incomingOpusMonoPackets: UInt64
        public let incomingOpusStereoPackets: UInt64
        /// Framing-invalid or out-of-bound Opus payloads; no sample data is decoded.
        public let incomingOpusInvalidPackets: UInt64
        /// Authenticated RTCP report blocks referring to our video SSRC.
        public let videoReceiverReports: UInt64
        public let videoFractionLost: UInt8?
        public let videoExtendedHighestSequence: UInt32?
        /// All incoming RTP whose AES-GCM tag authenticated, before payload parsing.
        /// Invalid authenticated padding can also increment the malformed count.
        public let incomingRTPAuthenticated: UInt64
        public let srtpRejectedPackets: UInt64
        public let srtpAuthenticationFailures: UInt64
        /// Candidate indices rejected before authentication; includes duplicates/old packets.
        public let srtpReplayDrops: UInt64
        public let srtpMalformedPackets: UInt64
        public let srtpSSRCBudgetDrops: UInt64
        /// Authenticated RTP mapped to an accepted incoming H.264 stream.
        public let incomingVideoRTPPackets: UInt64
        /// Completed access units delivered to the owner, before hardware decoding.
        public let incomingVideoAccessUnits: UInt64
        public let currentVideoRecovery: [VideoRecoveryCounters]
        public let h264DepacketizationFailures: UInt64
        /// Includes loss, queue limits and invalid assembled frames.
        public let h264DroppedFrames: UInt64
        /// Number of incoming streams currently suppressing delta frames until an IDR.
        public let h264WaitingForKeyFrame: Int
        /// PLI packets submitted to the transport, not acknowledged by the peer.
        public let videoPLISent: UInt64
        /// Flags belong to incoming streams, distinct from outbound send feedback.
        public let incomingVideoPLIEnabledStreams: Int
        public let incomingVideoNACKEnabledStreams: Int
        /// Value-free packet classes for diagnosis; no addresses, identifiers or payload.
        public let packetTrace: String
    }
    public enum Event: Sendable {
        case datagram(route: Int, Data)
        case connected
        case channelReady, channelUnavailable
        case text(Data)
        case binary(Data)
        case opus(Data, timestamp: UInt64)
        /// Pass-through mode: a packet as it arrived, in any order. `sequence` is its
        /// extended RTP sequence number less the telephone events of the stream, so a gap
        /// in it means lost audio while a gap in the timestamps alone is a DTX pause.
        case opusPacket(Data, timestamp: UInt64, sequence: UInt64)
        /// The packet with this timestamp did not arrive by its playout time; conceal it in
        /// its slot. `recovery` is the following packet if already there, for in-band FEC.
        case opusLost(timestamp: UInt64, frameSamples: Int, recovery: Data?)
        /// The peer ended the current media source. Clear its receive decoder and playout.
        case remoteAudioEnded
        /// Emitted immediately before the next packet after a sequence gap.
        case opusGap(missingPackets: Int, frameSamples: Int)
        /// Authenticated RTCP receiver-report interval loss (fraction out of 256).
        case opusRemoteLoss(fraction: UInt8)
        /// Recently heard contributors from authenticated, accepted Opus RTP.
        case audioContributors([UInt32])
        case h264(H264AccessUnit, ssrc: UInt32, mid: String, generation: UInt64, ordinal: UInt64)
        case remoteVideoEnded(ssrc: UInt32, mid: String, ordinal: UInt64)
        /// Feed this into HardwareVideoEncoder.encode(..., forceKeyFrame: true).
        case keyFrameRequested, screenShareKeyFrameRequested
        /// With `summarizesPeerFeedback`: one call-log line on what the peer reports about the
        /// audio and video it receives (loss, jitter, round-trip time, NACKs and PLIs).
        case peerFeedback(String)
    }
    private let engine: RTCEngine
    public init(configuration: Configuration = .init()) throws {
        engine = try RTCEngine(videoEnabled: configuration.videoEnabled, name: configuration.name, dataChannelEnabled: configuration.dataChannelEnabled, channelLabel: configuration.channelLabel,
            maximumDatagramBytes: configuration.maximumDatagramBytes, omitDTLSALPN: configuration.omitDTLSALPN, additionalReceiveVideoSections: configuration.additionalReceiveVideoSections, additionalSendReceiveVideoSections: configuration.additionalSendReceiveVideoSections, receiveVideoRTX: configuration.receiveVideoRTX, receiveOnlySharingVideo: configuration.receiveOnlySharingVideo, advertiseDataWireSSRC: configuration.advertiseDataWireSSRC, reserveSharingSender: configuration.reserveSharingSender, h264Profile: configuration.h264Profile, h264Level: configuration.h264Level, receiveCamera: configuration.receiveCamera, offerOpusRED: configuration.offerOpusRED, offerTelephoneEvents: configuration.offerTelephoneEvents, audioNACK: configuration.audioNACK, summarizesPeerFeedback: configuration.summarizesPeerFeedback, offerReducedSizeRTCP: configuration.offerReducedSizeRTCP, dataChannelOptional: configuration.dataChannelOptional, allowsDirectPresentation: configuration.allowsDirectPresentation, allowsDirectCameraUpgrade: configuration.allowsDirectCameraUpgrade)
        engine.audioPassThrough = configuration.audioPassThrough
        engine.simulatedAudioLoss = configuration.simulatesAudioLoss
    }
    public var diagnostics: Diagnostics { engine.diagnostics }
    public var remoteAudioPreferences: AudioPreferences? { engine.remoteAudioPreferences }
    /// Nil until a valid answer has been applied.
    public var screenShareSendProfile: String? { engine.screenShareSendProfile }
    public var screenShareReceiveMID: String? { engine.screenShareReceiveMID }
    var presentationMIDForVideoRouting: String? { engine.sharingMID }
    public var canReceiveCamera: Bool { engine.canReceiveCamera }
    public var canOfferDirectPresentation: Bool { engine.canOfferDirectPresentation }
    public var canOfferDirectCamera: Bool { engine.canOfferDirectCamera }
    public var canSendTelephoneEvent: Bool { engine.canSendTelephoneEvent }
    public var negotiatedVideo: VideoNegotiation? { engine.negotiatedVideo }
    public var negotiatedSRTPKeyBits: Int? { engine.negotiatedSRTPKeyBits }
    public var nextDeadline: UInt64? { engine.nextDeadline }
    public var selectedRoute: Int? { engine.selectedRoute }
    public var diagnosticState: String { engine.diagnosticState }
    /// Receive-audio diagnostics: arrival gaps of 80 ms or more, longest hold, highest jitter,
    /// losses concealed in their slot and those skipped.
    public var audioReceiveTimeline: [String] { engine.audioTimeline }
    public func health(now: UInt64) -> String { engine.health(now: now) }
    public func mediaHealth(now: UInt64) -> RTCMediaHealth { engine.mediaHealth(now: now) }
    /// Initial offer only. This version does not implement renegotiation or ICE restart.
    public func makeOffer() throws -> String { try engine.makeOffer() }
    func retainGatheredLocalDescription(_ sdp: String) { engine.retainGatheredLocalDescription(sdp) }
    public func makeDirectionOffer(holding: Bool) throws -> (id: UUID, sdp: String) {
        try engine.makeDirectionOffer(holding: holding)
    }
    public func makeDirectPresentationOffer(sending: Bool) throws -> (id: UUID, sdp: String) {
        try engine.makeDirectPresentationOffer(sending: sending)
    }
    public func makeDirectCameraOffer(sending: Bool = true) throws -> (id: UUID, sdp: String) {
        try engine.makeDirectCameraOffer(sending: sending)
    }
    public func cancelDirectionUpdate(id: UUID) { engine.cancelDirectionUpdate(id: id) }
    @discardableResult
    public func applyDirectionAnswer(_ sdp: String, id: UUID) throws -> RTCMediaDirectionUpdate {
        try engine.applyDirectionAnswer(sdp, id: id)
    }
    public func prepareDirectionAnswer(_ sdp: String, holding: Bool, cameraSending: Bool? = nil) throws -> RTCPeerMediaAnswer {
        try engine.prepareDirectionAnswer(sdp, holding: holding, cameraSending: cameraSending)
    }
    @discardableResult
    public func commitDirectionAnswer(id: UUID) throws -> RTCMediaDirectionUpdate {
        try engine.commitDirectionAnswer(id: id)
    }
    public func applyAnswer(_ sdp: String) throws -> [Candidate] {
        try engine.applyAnswer(sdp).map { Candidate(host: $0.host, port: $0.port, priority: $0.priority) }
    }
    /// Accept an initial direct audio/video offer. The owner appends a local
    /// ICE candidate to the SDP and registers the peer destinations as routes.
    public func answerOffer(_ sdp: String) throws -> (sdp: String, candidates: [Candidate]) {
        try answerOffer(sdp, meeting: false)
    }

    /// Accept a native mixer offer with the configured gallery and share capacity.
    public func answerMeetingOffer(_ sdp: String, wireMIDs: [String: String] = [:]) throws -> (sdp: String, candidates: [Candidate]) {
        try answerOffer(sdp, meeting: true, wireMIDs: wireMIDs)
    }

    private func answerOffer(_ sdp: String, meeting: Bool, wireMIDs: [String: String] = [:]) throws -> (sdp: String, candidates: [Candidate]) {
        let answer = try engine.answerOffer(sdp, meeting: meeting, wireMIDs: wireMIDs)
        return (answer.sdp, answer.remote.candidates.map { Candidate(host: $0.host, port: $0.port, priority: $0.priority) })
    }
    /// Register a ready connected UDP route. Address is the peer's 4- or 16-byte numeric IP.
    public func addRoute(id: Int, remoteAddress: Data, port: UInt16, now: UInt64) throws {
        try engine.addRoute(id: id, remoteAddress: remoteAddress, port: port, now: now)
    }
    /// Removing the selected route ends the call with a network failure, carrying `reason`.
    public func removeRoute(_ id: Int, reason: String? = nil) throws { try engine.removeRoute(id, reason: reason) }
    public func checkConsent(now: UInt64) throws { try engine.checkConsent(now: now) }
    /// When the selected route last answered a consent check, any datagram last arrived and
    /// audio last arrived, on the owner's monotonic millisecond clock.
    public var consentAt: UInt64? { engine.consentAt }
    public var lastInboundAt: UInt64? { engine.lastInboundAt }
    public var lastAudioAt: UInt64? { engine.lastAudioAt }
    public func receive(_ data: Data, route: Int, now: UInt64) throws { try engine.receive(data, route: route, now: now) }
    public func tick(now: UInt64) throws { try engine.tick(now: now) }
    /// Opus timestamps use 48 kHz. No PCM encoding is performed here.
    public func sendOpus(_ payload: Data, timestamp: UInt64, now: UInt64, sourceID: UUID? = nil) throws {
        try engine.sendOpus(payload, timestamp: timestamp, now: now, sourceID: sourceID)
    }
    public func sendOpusIfNegotiated(_ payload: Data, timestamp: UInt64, now: UInt64, sourceID: UUID?) throws -> Bool {
        try engine.sendOpus(payload, timestamp: timestamp, now: now, sourceID: sourceID)
    }
    public func sendTelephoneDigits(_ digits: [Character], now: UInt64, isCurrent: @escaping @Sendable () -> Bool) throws {
        try engine.sendTelephoneDigits(digits, now: now, isCurrent: isCurrent)
    }
    /// Request recovery after a decoder rejects a frame or lacks SPS/PPS. PLI is rate limited.
    public func retireIncomingVideo(mid: String) -> UInt64 { engine.retireIncomingVideo(mid: mid) }
    public func requestKeyFrame(ssrc: UInt32, now: UInt64) throws { try engine.requestKeyFrame(ssrc: ssrc, now: now) }
    public func sendH264(_ unit: H264AccessUnit, now: UInt64) throws { try engine.sendH264(unit, now: now) }
    public func sendScreenShare(_ unit: H264AccessUnit, now: UInt64) throws { try engine.sendScreenShare(unit, now: now) }
    /// Reliable ordered UTF-8 data, limited by the peer's max-message-size (at most 65536).
    public func sendText(_ utf8: Data, now: UInt64) throws { try engine.sendJSON(utf8, now: now) }
    /// Reliable ordered binary data, limited by the peer's max-message-size (at most 65536).
    public func sendBinary(_ data: Data, now: UInt64) throws { try engine.sendBinary(data, now: now) }
    public func takeEvents() -> [Event] { engine.takeEvents() }
}
