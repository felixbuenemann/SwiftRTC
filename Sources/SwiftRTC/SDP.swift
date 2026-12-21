import Foundation

enum RTCMediaDirection: String, CaseIterable, Sendable {
    case sendReceive = "sendrecv", sendOnly = "sendonly", receiveOnly = "recvonly", inactive

    var sends: Bool { self == .sendReceive || self == .sendOnly }
    var receives: Bool { self == .sendReceive || self == .receiveOnly }

    var reversed: Self {
        switch self {
        case .sendOnly: .receiveOnly
        case .receiveOnly: .sendOnly
        case .sendReceive, .inactive: self
        }
    }

    func intersection(_ other: Self) -> Self {
        switch (sends && other.sends, receives && other.receives) {
        case (true, true): .sendReceive
        case (true, false): .sendOnly
        case (false, true): .receiveOnly
        case (false, false): .inactive
        }
    }

    static func attribute(_ line: String) -> Self? {
        line.hasPrefix("a=") ? Self(rawValue: String(line.dropFirst(2))) : nil
    }

    static func parse(_ lines: [String], inheriting fallback: Self = .sendReceive) throws -> Self {
        let declared = lines.compactMap(Self.attribute)
        guard declared.count <= 1 else { throw SwiftRTCError("Duplicate SDP media directions.") }
        return declared.first ?? fallback
    }
}

struct RTCSDP: Sendable {
    // Payload types in the initial local offer are the peer's inbound mappings.
    static let offeredOpusPT: UInt8 = 111
    static let offeredREDPT: UInt8 = 97
    static let offeredVideoPT: UInt8 = 107
    static let offeredVideoRTXPT: UInt8 = 99
    // One source of truth for our offered H.264 receive NACK support.
    static let offeredVideoNACK = true
    struct Candidate: Hashable, Sendable { let host: String; let port: UInt16; let priority: UInt32 }
    struct Video: Sendable {
        let mid: String
        let wireMID: String?
        /// Number in the answer: use it when sending to the answerer.
        let payloadType: UInt8
        /// Number in our offer: use it for packets sent by the answerer.
        let receivePayloadType: UInt8
        let profileLevelID: String
        /// Remote-answer feedback controls the local sender's repair behavior.
        let nack: Bool
        let pli: Bool
        /// Receive NACK follows the local offer; libwebrtc's keyframe method is
        /// PLI by default independently of remote-answer rtcp-fb attributes.
        let receiveNACK: Bool
        let receivePLI: Bool
        let canSend: Bool
        let canReceive: Bool
        let midExtension: UInt8?
        let receiveSSRCs: ClosedRange<UInt32>?
        /// A share without an allocated range uses explicit SSRCs or the
        /// negotiated RTP MID. An empty set requires the MID on the packet.
        let unboundedSharingSSRCs: Set<UInt32>?
        let receiveRTXPayloadType: UInt8?
        let fidPairs: [UInt32: UInt32] // repair SSRC -> primary SSRC

        func matchesPacketMID(_ value: Data) -> Bool {
            value.elementsEqual(mid.utf8) || wireMID.map { value.elementsEqual($0.utf8) } == true
        }

        func claimsSource(_ ssrc: UInt32) -> Bool {
            receiveSSRCs?.contains(ssrc) == true || unboundedSharingSSRCs?.contains(ssrc) == true
        }

        func identifiesVideo(_ packet: RTCSRTP.Audio) -> Bool {
            guard packet.payloadType == receivePayloadType else { return false }
            if let id = midExtension, let mid = packet.extensions[id] { return matchesPacketMID(mid) }
            return claimsSource(packet.ssrc)
        }
    }
    let ufrag: String
    let password: String
    let fingerprint: Data
    let candidates: [Candidate]
    let opusPayloadType: UInt8
    let audioREDPayloadType: UInt8?
    let receiveOpusPayloadType: UInt8
    let receiveREDPayloadType: UInt8?
    let sendTelephoneEvents: [RTCTelephoneEvents.Format]
    let receiveTelephoneEvents: [RTCTelephoneEvents.Format]
    let audioMID: String
    let audioDirection: RTCMediaDirection
    let sctpPort: UInt16?
    let setup: String
    let audioNack: Bool
    let audioFECPreferred: Bool
    let audioDTXPreferred: Bool
    let iceLite: Bool
    private(set) var videos: [Video]
    let receiveRTXPayloadTypes: Set<UInt8>
    let maximumMessageSize: Int
    var canSendAudio: Bool { audioDirection.receives }
    var canReceiveAudio: Bool { audioDirection.sends }

    mutating func setDirectVideo(_ video: Video) {
        videos.removeAll { $0.mid == video.mid }
        videos.append(video)
    }

    init(answer: String, dataChannelOffered: Bool = true, receiveVideoRTX: Bool = false, h264Profile: H264Profile = .baseline, h264Level: UInt8? = nil, answeringOffer: Bool = false, dataChannelOptional: Bool = false, wireMIDs: [String: String] = [:], receiveVideoPayloads: [String: UInt8] = [:]) throws {
        let (session, sections) = try Self.splitSections(answer)
        // RFC 8843 permits an accepted BUNDLE-only section to use port zero;
        // a zero-port section without bundle-only is rejected.
        let active = sections.filter {
            $0[0].split(separator: " ").dropFirst().first != "0" || $0.contains("a=bundle-only")
        }
        let activeLines = session + active.flatMap { $0 }
        func unique(_ prefix: String) throws -> String {
            let values = Set(activeLines.filter { $0.hasPrefix(prefix) }.map { String($0.dropFirst(prefix.count)) })
            guard values.count == 1, let value = values.first, !value.isEmpty else { throw SwiftRTCError("Missing or conflicting SDP \(prefix).") }
            return value
        }
        ufrag = try unique("a=ice-ufrag:"); password = try unique("a=ice-pwd:")
        guard (4...256).contains(ufrag.utf8.count), (22...256).contains(password.utf8.count),
              !ufrag.contains(where: \.isWhitespace), !password.contains(where: \.isWhitespace) else { throw SwiftRTCError("Invalid ICE credentials.") }
        let hash = try unique("a=fingerprint:sha-256 ").split(separator: ":")
        guard hash.count == 32 else { throw SwiftRTCError("A SHA-256 DTLS fingerprint is required.") }
        fingerprint = try Data(hash.map { value in
            guard value.count == 2, let byte = UInt8(value, radix: 16) else { throw SwiftRTCError("Invalid DTLS fingerprint.") }; return byte
        })
        setup = try unique("a=setup:")
        guard setup == "passive" || setup == "active" || (answeringOffer && setup == "actpass") else {
            throw SwiftRTCError("Unsupported SDP DTLS role.")
        }
        iceLite = activeLines.contains("a=ice-lite")
        let bundle = session.first(where: { $0.hasPrefix("a=group:BUNDLE ") }).map { Set($0.dropFirst(15).split(separator: " ").map(String.init)) } ?? []
        var mids: Set<String> = [], foundOpus: UInt8?, foundAudioNack = false, foundSCTP: UInt16?, foundVideos: [Video] = []
        var maxMessage = 65536, foundFEC = false, foundDTX = false
        var foundRED: UInt8?, foundAudioMID: String?, foundAudioDirection = RTCMediaDirection.inactive
        var telephoneEvents: [RTCTelephoneEvents.Format] = []
        let sessionDirection = try RTCMediaDirection.parse(session)
        for section in active {
            let media = section[0].dropFirst(2).split(separator: " ").map(String.init)
            guard media.count >= 4, ["audio", "video", "application"].contains(media[0]) else { throw SwiftRTCError("Unsupported SDP media section.") }
            let midLines = section.filter { $0.hasPrefix("a=mid:") }
            guard midLines.count == 1, let midLine = midLines.first else { throw SwiftRTCError("Each media section needs one MID.") }
            let mid = String(midLine.dropFirst(6))
            guard !mid.isEmpty, mid.utf8.count <= 16, !mid.contains(where: \.isWhitespace), mids.insert(mid).inserted,
                  active.count == 1 || bundle.contains(mid) else { throw SwiftRTCError("All active media must share one BUNDLE transport and unique MIDs.") }
            if media[0] == "application" {
                if dataChannelOffered && dataChannelOptional && setup == "active" { continue }
                guard setup != "active" else { throw SwiftRTCError("The DTLS server does not support SCTP data channels.") }
                guard dataChannelOffered, foundSCTP == nil, media[2] == "UDP/DTLS/SCTP", media[3] == "webrtc-datachannel",
                      let line = section.first(where: { $0.hasPrefix("a=sctp-port:") }),
                      let port = UInt16(line.dropFirst(12)), port > 0 else { throw SwiftRTCError("Unsupported SCTP media section.") }
                foundSCTP = port
                if let line = section.first(where: { $0.hasPrefix("a=max-message-size:") }) {
                    guard let value = UInt64(line.dropFirst(19)) else { throw SwiftRTCError("Invalid SCTP message size.") }
                    maxMessage = value == 0 ? 65536 : Int(min(65536, value))
                }
                continue
            }
            guard media[2] == "UDP/TLS/RTP/SAVPF", section.contains("a=rtcp-mux") else { throw SwiftRTCError("RTP requires secure AVPF and RTCP multiplexing.") }
            let direction = try RTCMediaDirection.parse(section, inheriting: sessionDirection)
            let accepted = Set(media.dropFirst(3).compactMap(UInt8.init))
            var mappings: [UInt8: String] = [:]
            for line in section where line.hasPrefix("a=rtpmap:") {
                let parts = line.dropFirst(9).split(separator: " ", maxSplits: 1)
                guard parts.count == 2, let pt = UInt8(parts[0]), pt <= 127, accepted.contains(pt), mappings[pt] == nil else { throw SwiftRTCError("Invalid SDP codec mapping.") }
                mappings[pt] = parts[1].lowercased()
            }
            func feedback(_ pt: UInt8, _ name: String) -> Bool { section.contains("a=rtcp-fb:\(pt) \(name)") || section.contains("a=rtcp-fb:* \(name)") }
            if media[0] == "audio" {
                guard foundOpus == nil, let opus = mappings.first(where: { $0.value == "opus/48000/2" })?.key else { throw SwiftRTCError("Exactly one Opus audio section is supported.") }
                foundOpus = opus; foundAudioMID = mid; foundAudioNack = feedback(opus, "nack")
                foundAudioDirection = direction
                telephoneEvents = RTCTelephoneEvents.formats(mappings: mappings, lines: section)
                let fmtpLines = section.filter { $0.hasPrefix("a=fmtp:\(opus) ") }
                guard fmtpLines.count <= 1 else { throw SwiftRTCError("Duplicate Opus format parameters.") }
                var preferences: [String: String] = [:]
                if let line = fmtpLines.first {
                    for raw in line.dropFirst("a=fmtp:\(opus) ".count).split(separator: ";") {
                        let pair = raw.split(separator: "=", maxSplits: 1).map { $0.trimmingCharacters(in: .whitespaces).lowercased() }
                        guard pair.count == 2, preferences[pair[0]] == nil else { throw SwiftRTCError("Invalid Opus format parameters.") }
                        preferences[pair[0]] = pair[1]
                    }
                }
                for name in ["useinbandfec", "usedtx"] {
                    guard preferences[name] == nil || preferences[name] == "0" || preferences[name] == "1" else {
                        throw SwiftRTCError("Invalid Opus receive preference.")
                    }
                }
                foundFEC = preferences["useinbandfec"] == "1"
                foundDTX = preferences["usedtx"] == "1"
                let reds = mappings.filter { $0.value == "red/48000/2" }
                guard reds.count <= 1 else { throw SwiftRTCError("Multiple Opus RED payload types are unsupported.") }
                if let red = reds.first {
                    // The answer's numbers are what the peer wants to receive. Teams remaps
                    // Opus (observed 102) while keeping RED; inbound packets still use the
                    // offered numbers, so only the answer's own consistency is required.
                    guard red.key != opus, section.contains("a=fmtp:\(red.key) \(opus)/\(opus)") else {
                        throw SwiftRTCError("Unsupported Opus RED mapping.")
                    }
                    foundRED = red.key
                }
            } else {
                let midExtension = section.compactMap { line -> UInt8? in
                    guard line.hasPrefix("a=extmap:"), line.contains(" urn:ietf:params:rtp-hdrext:sdes:mid") else { return nil }
                    return line.dropFirst(9).split(separator: " ").first?.split(separator: "/").first.flatMap { UInt8($0) }
                }.first
                if let midExtension, !(1...14).contains(midExtension) { throw SwiftRTCError("Only one-byte MID extension IDs 1...14 are supported.") }
                let rangeLines = section.filter { $0.hasPrefix("a=x-ssrc-range:") }
                guard rangeLines.count <= 1 else { throw SwiftRTCError("Duplicate incoming video SSRC range.") }
                var receiveSSRCs: ClosedRange<UInt32>?
                if let line = rangeLines.first {
                    let bounds = line.dropFirst("a=x-ssrc-range:".count).split(separator: "-", omittingEmptySubsequences: false)
                    guard bounds.count == 2, let lower = UInt32(bounds[0]), let upper = UInt32(bounds[1]), lower > 0, lower <= upper else {
                        throw SwiftRTCError("Invalid incoming video SSRC range.")
                    }
                    receiveSSRCs = lower...upper
                }
                let wireMID = wireMIDs[mid]
                if let wireMID {
                    guard receiveSSRCs != nil, !wireMID.isEmpty, wireMID.utf8.count <= 16,
                          let root = active.first(where: { $0.contains("a=mid:" + wireMID) }),
                          root[0].hasPrefix("m=video ") else {
                        throw SwiftRTCError("Invalid packed video MID binding.")
                    }
                }
                let unboundedSharingSSRCs: Set<UInt32>?
                if receiveSSRCs == nil, section.contains("a=label:applicationsharing-video") {
                    let explicit = section.compactMap { line -> UInt32? in
                        guard line.hasPrefix("a=ssrc:"),
                              let id = UInt32(line.dropFirst(7).split(separator: " ").first ?? ""), id > 0 else { return nil }
                        return id
                    }
                    guard explicit.count <= 64 else { throw SwiftRTCError("Too many negotiated presentation sources.") }
                    unboundedSharingSSRCs = Set(explicit)
                } else { unboundedSharingSSRCs = nil }
                var fidPairs: [UInt32: UInt32] = [:]
                var fidPrimaries = Set<UInt32>()
                for line in section where receiveVideoRTX && line.hasPrefix("a=ssrc-group:FID ") {
                    let values = line.dropFirst("a=ssrc-group:FID ".count).split(separator: " ")
                    guard values.count == 2, let primary = UInt32(values[0]), let repair = UInt32(values[1]),
                          primary > 0, repair > 0, primary != repair, fidPairs[repair] == nil,
                          fidPrimaries.insert(primary).inserted,
                          receiveSSRCs.map({ $0.contains(primary) && $0.contains(repair) }) ?? true else {
                        throw SwiftRTCError("Invalid incoming video FID association.")
                    }
                    fidPairs[repair] = primary
                }
                var supported: [Video] = []
                for (pt, codec) in mappings where codec == "h264/90000" {
                    let fmtp = section.first(where: { $0.hasPrefix("a=fmtp:\(pt) ") }).map { String($0.dropFirst("a=fmtp:\(pt) ".count)) } ?? ""
                    guard let profile = Self.h264ProfileLevel(fmtp, configuredProfile: h264Profile, configuredLevel: h264Level) else { continue }
                    let rtxPayloads = mappings.filter { $0.value == "rtx/90000" }.compactMap { rtxPT, _ -> UInt8? in
                        let lines = section.filter { $0.hasPrefix("a=fmtp:\(rtxPT) ") }
                        guard lines.count == 1 else { return nil }
                        let params = lines[0].dropFirst("a=fmtp:\(rtxPT) ".count).split(separator: ";")
                        let apt = params.compactMap { item -> UInt8? in
                            let pair = item.split(separator: "=", maxSplits: 1).map { $0.trimmingCharacters(in: .whitespaces).lowercased() }
                            return pair.count == 2 && pair[0] == "apt" ? UInt8(pair[1]) : nil
                        }
                        return apt.count == 1 && apt[0] == pt ? rtxPT : nil
                    }
                    let rtx: UInt8?
                    if receiveVideoRTX && rtxPayloads.count == 1, let pt = rtxPayloads.first,
                       answeringOffer || pt == Self.offeredVideoRTXPT { rtx = pt }
                    else { rtx = nil }
                    let canReceive = direction.sends
                    let nack = feedback(pt, "nack"), pli = feedback(pt, "nack pli")
                    supported.append(Video(mid: mid, wireMID: wireMID, payloadType: pt, receivePayloadType: answeringOffer ? pt : receiveVideoPayloads[mid] ?? Self.offeredVideoPT, profileLevelID: profile, nack: nack, pli: pli,
                        receiveNACK: canReceive && (answeringOffer ? nack : Self.offeredVideoNACK),
                        receivePLI: canReceive && (!answeringOffer || pli), canSend: direction.receives,
                        canReceive: canReceive, midExtension: midExtension, receiveSSRCs: receiveSSRCs, unboundedSharingSSRCs: unboundedSharingSSRCs, receiveRTXPayloadType: rtx, fidPairs: fidPairs))
                }
                guard !supported.isEmpty || direction == .inactive else { throw SwiftRTCError("Video requires baseline H.264, packetization-mode=1 and level <= 4.2.") }
                foundVideos.append(contentsOf: supported.sorted { $0.payloadType < $1.payloadType })
            }
        }
        guard let foundOpus, let foundAudioMID else { throw SwiftRTCError("An Opus section is required.") }
        audioMID = foundAudioMID
        audioDirection = foundAudioDirection
        opusPayloadType = foundOpus; audioREDPayloadType = foundRED; audioNack = foundAudioNack; audioFECPreferred = foundFEC; audioDTXPreferred = foundDTX; sctpPort = foundSCTP; videos = foundVideos; maximumMessageSize = maxMessage
        receiveRTXPayloadTypes = Set(foundVideos.compactMap(\.receiveRTXPayloadType))
        receiveOpusPayloadType = answeringOffer ? foundOpus : Self.offeredOpusPT
        receiveREDPayloadType = foundRED.map { answeringOffer ? $0 : Self.offeredREDPT }
        let videoPayloadTypes = Set(foundVideos.flatMap { [$0.payloadType, $0.receivePayloadType] + ($0.receiveRTXPayloadType.map { [$0] } ?? []) })
        sendTelephoneEvents = telephoneEvents.filter { !videoPayloadTypes.contains($0.payloadType) }
        receiveTelephoneEvents = sendTelephoneEvents.compactMap { format in
            let pt = answeringOffer ? format.payloadType
                : RTCTelephoneEvents.offered.first { $0.samplesPerMillisecond == format.samplesPerMillisecond }?.payloadType
            guard let pt, !videoPayloadTypes.contains(pt) else { return nil }
            return .init(payloadType: pt, samplesPerMillisecond: format.samplesPerMillisecond, events: format.events)
        }
        guard !videos.contains(where: { $0.payloadType == foundOpus }) else { throw SwiftRTCError("BUNDLE payload type collides with Opus.") }
        var found: Set<Candidate> = []
        for line in activeLines where line.hasPrefix("a=candidate:") {
            let values = line.split(separator: " ")
            guard values.count >= 8, values[1] == "1", values[2].lowercased() == "udp",
                  let priority = UInt32(values[3]), let port = UInt16(values[5]), port > 0,
                  values[6] == "typ", ["host", "srflx", "relay", "prflx"].contains(String(values[7])) else { continue }
            let host = String(values[4])
            guard host.utf8.count <= 253, host.unicodeScalars.allSatisfy({ CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.:-").contains($0) }) else { throw SwiftRTCError("Invalid ICE host.") }
            found.insert(Candidate(host: host, port: port, priority: priority))
            guard found.count <= 32 else { throw SwiftRTCError("Too many ICE candidates.") }
        }
        guard !found.isEmpty else { throw SwiftRTCError("No supported UDP candidates.") }
        candidates = found.sorted { $0.priority > $1.priority }
    }

    /// Answer payload numbers control sending; our offer controls receive dispatch.
    func incomingVideo(for packet: RTCSRTP.Audio, boundVideo: Video? = nil) -> Video? {
        // A sender can stop attaching its MID after the source has been
        // identified. Keep that binding only for the life of its receiver.
        if let boundVideo, boundVideo.unboundedSharingSSRCs?.isEmpty == true,
           let id = boundVideo.midExtension, packet.payloadType == boundVideo.receivePayloadType {
            if let mid = packet.extensions[id], !boundVideo.matchesPacketMID(mid) { return nil }
            return boundVideo
        }
        var match: Video?
        var bestSpecificity = -1
        var ambiguous = false
        for video in videos where video.canReceive && video.receivePayloadType == packet.payloadType {
            if let range = video.receiveSSRCs, !range.contains(packet.ssrc) { continue }
            let packetMID = video.midExtension.flatMap { packet.extensions[$0] }
            if let packetMID, !video.matchesPacketMID(packetMID) { continue }
            if let explicit = video.unboundedSharingSSRCs {
                if explicit.isEmpty {
                    guard packetMID != nil else { continue }
                } else {
                    guard explicit.contains(packet.ssrc) else { continue }
                }
            }
            // A direct camera can omit a source range while its presentation
            // uses the same payload type and declares a source or a MID.
            let specificity = packetMID != nil ? 2 : (video.receiveSSRCs != nil || video.unboundedSharingSSRCs?.isEmpty == false ? 1 : 0)
            if specificity > bestSpecificity {
                match = video
                bestSpecificity = specificity
                ambiguous = false
            } else if specificity == bestSpecificity, match?.mid != video.mid {
                ambiguous = true
            }
        }
        return ambiguous ? nil : match
    }
    func isIncomingOpus(payloadType: UInt8) -> Bool { payloadType == receiveOpusPayloadType }

    static func splitSections(_ description: String) throws -> (session: [String], media: [[String]]) {
        guard description.utf8.count < 131072 else { throw SwiftRTCError("SDP description too large.") }
        let lines = description.split(whereSeparator: \.isNewline).map(String.init)
        guard lines.first == "v=0" else { throw SwiftRTCError("Invalid SDP version.") }
        var session: [String] = [], sections: [[String]] = []
        for line in lines {
            if line.hasPrefix("m=") { sections.append([line]) }
            else if sections.isEmpty { session.append(line) }
            else { sections[sections.count - 1].append(line) }
        }
        guard sections.count <= 32 else { throw SwiftRTCError("Too many SDP media sections.") }
        return (session, sections)
    }

    /// The H.264 format offered for video: Teamz's validated hardware limits, or a plain
    /// profile and level when `level` is set (for example High 5.1 for sharp screen sharing).
    static func h264Format(profile: H264Profile, level: UInt8?) -> String {
        if let level { return "profile-level-id=\(h264ProfileLevelID(profile: profile, level: level));packetization-mode=1;level-asymmetry-allowed=1" }
        return profile == .high ? "profile-level-id=64001f;packetization-mode=1;level-asymmetry-allowed=1;max-fs=8160;max-mbps=244800;max-fps=3000" : "profile-level-id=42e01f;packetization-mode=1;level-asymmetry-allowed=1;max-fs=3600;max-mbps=108000;max-fps=3000"
    }
    static func h264ProfileLevelID(profile: H264Profile, level: UInt8?) -> String {
        (profile == .high ? "6400" : "42e0") + String(format: "%02x", level ?? 0x1f)
    }
    static func h264ProfileLevel(_ fmtp: String, configuredProfile: H264Profile, configuredLevel: UInt8? = nil) -> String? {
        var parameters: [String: String] = [:]
        for value in fmtp.split(separator: ";") {
            let pair = value.split(separator: "=", maxSplits: 1).map { $0.trimmingCharacters(in: .whitespaces) }
            if pair.count == 2 { parameters[pair[0].lowercased()] = pair[1].lowercased() }
        }
        let profile = parameters["profile-level-id"] ?? "42e01f"
        guard parameters["packetization-mode"] == "1", profile.count == 6,
              UInt32(profile, radix: 16) != nil,
              profile.hasPrefix("42") || (configuredProfile == .high && profile.hasPrefix("6400")),
              let level = UInt8(profile.suffix(2), radix: 16), level <= max(configuredLevel ?? 0, profile.hasPrefix("6400") ? 31 : 42) else { return nil }
        return profile
    }

    static func offer(ufrag: String, password: String, fingerprint: Data, ssrc: UInt32, videoSSRC: UInt32? = nil, tlsID: String = UUID().uuidString.lowercased(), dataChannelEnabled: Bool = true, additionalReceiveVideoSections: Int = 0, extraSendVideoSSRCs: [UInt32] = [], receiveVideoRTX: Bool = false, receiveOnlySharingVideo: Bool = false, dataWireSSRC: UInt32? = nil, sharingSenderSSRC: UInt32? = nil, h264Profile: H264Profile = .baseline, h264Level: UInt8? = nil, offerReducedSizeRTCP: Bool = false, name: String = "SwiftRTC", receiveCamera: Bool = true, offerOpusRED: Bool = true, offerAudioNACK: Bool = true, offerTelephoneEvents: Bool = true) throws -> String {
        let cname = name.lowercased()
        guard (0...19).contains(additionalReceiveVideoSections),
              (!receiveOnlySharingVideo || (videoSSRC != nil && additionalReceiveVideoSections < 19)),
              dataWireSSRC.map({ dataChannelEnabled && $0 > 1 && $0 != ssrc && $0 != videoSSRC && $0 != sharingSenderSSRC && !extraSendVideoSSRCs.contains($0) }) ?? true,
              sharingSenderSSRC.map({ receiveOnlySharingVideo && $0 > 1 && $0 != ssrc && $0 != videoSSRC && !extraSendVideoSSRCs.contains($0) }) ?? true,
              extraSendVideoSSRCs.count <= min(5, additionalReceiveVideoSections),
              Set(extraSendVideoSSRCs).count == extraSendVideoSSRCs.count, extraSendVideoSSRCs.allSatisfy({ $0 > 1 && $0 != ssrc && $0 != videoSSRC }),
              videoSSRC != nil || additionalReceiveVideoSections == 0,
              fingerprint.count == 32, !tlsID.isEmpty, tlsID.utf8.count <= 255,
              tlsID.utf8.allSatisfy({ (33...126).contains($0) }) else { throw SwiftRTCError("Invalid local DTLS identity.") }
        let hash = fingerprint.map { String(format: "%02X", $0) }.joined(separator: ":")
        let transport = ["a=ice-ufrag:\(ufrag)", "a=ice-pwd:\(password)", "a=fingerprint:sha-256 \(hash)", "a=setup:actpass", "a=tls-id:\(tlsID)"]
        let h264Format = Self.h264Format(profile: h264Profile, level: h264Level)
        let videoFormats = receiveVideoRTX ? "107 99" : "107"
        let reducedRTCP = offerReducedSizeRTCP ? ["a=rtcp-rsize"] : []
        let rtxLines = receiveVideoRTX ? ["a=rtpmap:99 rtx/90000", "a=fmtp:99 apt=107"] : []
        let videoMIDs = videoSSRC == nil ? [] : (1...(1 + additionalReceiveVideoSections)).map(String.init)
        let sharingMID = String(2 + additionalReceiveVideoSections)
        let applicationMID = String(videoSSRC == nil ? 1 : 2 + additionalReceiveVideoSections + (receiveOnlySharingVideo ? 1 : 0))
        let bundleMIDs = ["0"] + videoMIDs + (receiveOnlySharingVideo ? [sharingMID] : []) + (dataChannelEnabled ? [applicationMID] : [])
        let reservedChannels = !extraSendVideoSSRCs.isEmpty || sharingSenderSSRC != nil
        let audioStream = reservedChannels ? cname + "-audio" : cname
        let cameraStream = reservedChannels ? cname + "-video" : cname
        let telephoneEvents = offerTelephoneEvents ? RTCTelephoneEvents.offered : []
        let audioFormats = (["111"] + (offerOpusRED ? ["97"] : []) + telephoneEvents.map { String($0.payloadType) }).joined(separator: " ")
        var lines = ["v=0", "o=- 1 1 IN IP4 0.0.0.0", "s=\(name)", "t=0 0", "a=group:BUNDLE \(bundleMIDs.joined(separator: " "))", "a=msid-semantic: WMS \(reservedChannels ? "*" : cname)", "a=ice-options:trickle",
            "m=audio 9 UDP/TLS/RTP/SAVPF \(audioFormats)", "c=IN IP4 0.0.0.0", "a=mid:0", "a=sendrecv", "a=rtcp-mux"] + transport + [
            "a=rtpmap:111 opus/48000/2", "a=fmtp:111 minptime=10;useinbandfec=1"] + (offerOpusRED ? ["a=rtpmap:97 red/48000/2", "a=fmtp:97 111/111"] : []) + (offerAudioNACK ? ["a=rtcp-fb:111 nack"] : []) + ["a=ssrc:\(ssrc) cname:\(cname)", "a=ssrc:\(ssrc) msid:\(audioStream) microphone", "a=msid:\(audioStream) microphone"]
        lines += telephoneEvents.flatMap(\.attributes)
        if let videoSSRC {
            lines += ["m=video 9 UDP/TLS/RTP/SAVPF \(videoFormats)", "c=IN IP4 0.0.0.0", "a=mid:1", receiveCamera ? "a=sendrecv" : "a=sendonly", "a=rtcp-mux"] + transport + [
                "a=rtpmap:107 H264/90000", "a=fmtp:107 \(h264Format)",
            ] + (Self.offeredVideoNACK ? ["a=rtcp-fb:107 nack"] : []) + [
                "a=rtcp-fb:107 nack pli", "a=extmap:1 urn:ietf:params:rtp-hdrext:sdes:mid",
                "a=ssrc:\(videoSSRC) cname:\(cname)", "a=ssrc:\(videoSSRC) msid:\(cameraStream) camera", "a=msid:\(cameraStream) camera"] + rtxLines + reducedRTCP
        }
        if videoSSRC != nil, additionalReceiveVideoSections > 0 {
            for mid in 2...(1 + additionalReceiveVideoSections) {
                let extraIndex = mid - 2
                let sending = extraIndex < extraSendVideoSSRCs.count
                lines += ["m=video 9 UDP/TLS/RTP/SAVPF \(videoFormats)", "c=IN IP4 0.0.0.0", "a=mid:\(mid)", sending ? "a=sendrecv" : "a=recvonly", "a=rtcp-mux"] + transport + [
                    "a=rtpmap:107 H264/90000", "a=fmtp:107 \(h264Format)",
                    "a=rtcp-fb:107 nack", "a=rtcp-fb:107 nack pli", "a=extmap:1 urn:ietf:params:rtp-hdrext:sdes:mid"] + rtxLines + reducedRTCP
                if sending {
                    lines += ["a=ssrc:\(extraSendVideoSSRCs[extraIndex]) cname:\(cname)", "a=ssrc:\(extraSendVideoSSRCs[extraIndex]) msid:- camera-\(mid)", "a=msid:- camera-\(mid)"]
                }
            }
        }
        // Screen negotiation uses a dedicated MID and optional sender SSRC.
        // Building the offer never starts the capture source.
        if receiveOnlySharingVideo {
            lines += ["m=video 9 UDP/TLS/RTP/SAVPF \(videoFormats)", "c=IN IP4 0.0.0.0", "a=mid:\(sharingMID)", sharingSenderSSRC == nil ? "a=recvonly" : "a=sendrecv", "a=label:applicationsharing-video", "a=rtcp-mux"] + transport + [
                "a=rtpmap:107 H264/90000", "a=fmtp:107 \(h264Format)",
                "a=rtcp-fb:107 nack", "a=rtcp-fb:107 nack pli", "a=extmap:1 urn:ietf:params:rtp-hdrext:sdes:mid"] + rtxLines + reducedRTCP
            if let sharingSenderSSRC {
                lines += ["a=ssrc:\(sharingSenderSSRC) cname:\(cname)", "a=ssrc:\(sharingSenderSSRC) msid:- sharing", "a=msid:- sharing"]
            }
        }
        if dataChannelEnabled {
            lines += ["m=application 9 UDP/DTLS/SCTP webrtc-datachannel", "c=IN IP4 0.0.0.0", "a=mid:\(applicationMID)"] + transport + ["a=sctp-port:5000", "a=max-message-size:65536"]
            if let dataWireSSRC { lines.append("a=x-ssrc-range:\(dataWireSSRC)-\(dataWireSSRC)") }
        }
        return lines.joined(separator: "\r\n") + "\r\n"
    }
}
