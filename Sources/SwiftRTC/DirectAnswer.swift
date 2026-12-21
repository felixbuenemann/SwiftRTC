import Foundation

extension RTCSDP {
    struct OfferAnswer {
        let sdp: String
        let remote: RTCSDP
        let cameraMID: String?
        let sharingMID: String?
    }

    struct MeetingAnswerOptions {
        let cameraSections: Int
        let receiveSharing: Bool
        let sharingSSRC: UInt32?
        let receiveRTX: Bool
        let dataChannel: Bool
        let dataWireSSRC: UInt32?
        let reducedSizeRTCP: Bool
    }

    /// Direct calls can receive one camera and a separate presentation. A
    /// meeting can additionally negotiate gallery cameras and a share sender.
    static func answer(to offer: String, ufrag: String, password: String, fingerprint: Data, audioNACK: Bool = true,
                       audioSSRC: UInt32, videoSSRC: UInt32?, h264Profile: H264Profile, h264Level: UInt8? = nil,
                       allowsDirectPresentation: Bool = true,
                       meeting: MeetingAnswerOptions? = nil, wireMIDs: [String: String] = [:], name: String = "SwiftRTC") throws -> OfferAnswer {
        let cname = name.lowercased()
        let parts = try splitSections(offer)
        let sessionDirection = try RTCMediaDirection.parse(parts.session)
        let sections = try parts.media.map { try OfferedMedia($0, inheriting: sessionDirection) }
        guard Set(sections.map(\.mid)).count == sections.count else {
            throw SwiftRTCError("Duplicate offered media identifiers.")
        }
        let bundles = parts.session.filter { $0.hasPrefix("a=group:BUNDLE ") }
        let bundle = bundles.first?.dropFirst("a=group:BUNDLE ".count).split(separator: " ").map(String.init) ?? []
        guard bundles.count <= 1, Set(bundle).count == bundle.count, Set(bundle).isSubset(of: Set(sections.map(\.mid))) else {
            throw SwiftRTCError("Invalid BUNDLE group in the SDP offer.")
        }
        let timing = parts.session.filter { $0.hasPrefix("t=") }
        guard timing.count == 1, let time = timing.first,
              time.dropFirst(2).split(separator: " ").count == 2,
              time.dropFirst(2).split(separator: " ").allSatisfy({ UInt64($0) != nil }),
              let audio = sections.first(where: { $0.kind == "audio" && $0.isRTP && $0.direction == .sendReceive
                  && (!$0.bundleOnly || bundle.contains($0.mid)) && $0.payload(for: "opus/48000/2") != nil }),
              let opus = audio.payload(for: "opus/48000/2") else {
            throw SwiftRTCError("The offer must provide bidirectional Opus audio.")
        }
        let red = audio.payload(for: "red/48000/2").flatMap { pt in
            audio.formatParameters(pt) == "\(opus)/\(opus)" ? pt : nil
        }
        let eventCodecs = ["telephone-event/48000", "telephone-event/48000/1",
                           "telephone-event/8000", "telephone-event/8000/1"]
        var events: [UInt8: String] = [:]
        for codec in eventCodecs {
            for pt in audio.payloads(for: codec) { events[pt] = codec }
        }
        let telephoneEvents = RTCTelephoneEvents.formats(mappings: events, lines: audio.lines)
        let audioPayloads = [opus] + (red.map { [$0] } ?? []) + telephoneEvents.map(\.payloadType)

        var video = bundle.contains(audio.mid) ? selectVideo(sections, bundle: Set(bundle), audioPayloads: audioPayloads,
                            videoSSRC: videoSSRC, profile: h264Profile, level: h264Level, allowsDirectPresentation: allowsDirectPresentation,
                            meeting: meeting) : []
        if meeting == nil {
            let otherSources = video.filter { !$0.sharing }.reduce(into: audio.sourceIDs) {
                $0.formUnion($1.section.sourceIDs)
            }
            video.removeAll { $0.sharing && !otherSources.isDisjoint(with: $0.section.sourceIDs) }
        }
        // BUNDLE attributes can live on a section the answer will reject.
        let bundleTag = bundle.contains(audio.mid) ? sections.first { $0.mid == bundle.first } : nil
        let inheritedTransport = bundleTag?.lines.filter { line in
            ["a=ice-ufrag:", "a=ice-pwd:", "a=fingerprint:", "a=setup:", "a=candidate:"].contains { line.hasPrefix($0) }
        } ?? []
        let transportLines = parts.session + inheritedTransport
        let audioLines = audio.filtered(keeping: audioPayloads)
        let peerVideo = video.flatMap { $0.section.filtered(keeping: $0.payloads, direction: $0.direction.reversed) }
        let mediaLines = transportLines + audioLines + peerVideo
        let canAnswerData = meeting?.dataChannel == true && bundle.contains(audio.mid) && !mediaLines.contains("a=setup:active")
        let data = canAnswerData ? sections.first { bundle.contains($0.mid) && $0.isSCTP } : nil
        let peerData = data.map { [$0.mediaLine(port: $0.fields[1], formats: [$0.fields[3]])] + $0.lines } ?? []
        let remote = try RTCSDP(answer: sdpLines(mediaLines + peerData),
                                dataChannelOffered: data != nil, receiveVideoRTX: meeting?.receiveRTX ?? false,
                                h264Profile: h264Profile, h264Level: h264Level, answeringOffer: true, wireMIDs: wireMIDs)
        let setup = remote.setup == "active" ? "passive" : "active"
        let hash = fingerprint.map { String(format: "%02X", $0) }.joined(separator: ":")
        let transport = ["a=ice-ufrag:\(ufrag)", "a=ice-pwd:\(password)", "a=fingerprint:sha-256 \(hash)", "a=setup:\(setup)"]
        var answer = ["v=0", "o=- \(UInt64.random(in: 1...UInt64(Int64.max))) 1 IN IP4 0.0.0.0", "s=\(name)", time, "a=msid-semantic: WMS \(cname)"]
        if bundle.contains(audio.mid) {
            // Advertise the retained socket on the answer's audio BUNDLE tag.
            let tags = [audio.mid] + video.map(\.section.mid) + (data.map { [$0.mid] } ?? [])
            answer.append("a=group:BUNDLE " + tags.joined(separator: " "))
        }
        let videoByMID = Dictionary(uniqueKeysWithValues: video.map { ($0.section.mid, $0) })
        for section in sections {
            switch section.mid {
            case audio.mid:
                answer += section.localHeader(payloads: audioPayloads, direction: .sendReceive) + transport + [
                    "a=rtpmap:\(opus) opus/48000/2", "a=fmtp:\(opus) minptime=10;useinbandfec=1"
                ]
                if let red { answer += ["a=rtpmap:\(red) red/48000/2", "a=fmtp:\(red) \(opus)/\(opus)"] }
                answer += telephoneEvents.flatMap(\.attributes)
                if audioNACK, remote.audioNack { answer.append("a=rtcp-fb:\(opus) nack") }
                answer += senderLines(ssrc: audioSSRC, track: "microphone", cname: cname)
            case let mid where mid == data?.mid:
                answer += [section.mediaLine(port: "9", formats: [section.fields[3]]), "c=IN IP4 0.0.0.0", "a=mid:\(section.mid)"] + transport
                answer += ["a=sctp-port:5000", "a=max-message-size:65536"]
                if let ssrc = meeting?.dataWireSSRC { answer.append("a=x-ssrc-range:\(ssrc)-\(ssrc)") }
            default:
                if let selection = videoByMID[section.mid] {
                    answer += selection.answerLines(transport: transport, reducedSizeRTCP: meeting?.reducedSizeRTCP ?? false,
                                                    advertiseReceiveLimits: meeting != nil, cname: cname)
                } else {
                    answer += [section.mediaLine(port: "0", formats: [section.fields[3]]), "c=IN IP4 0.0.0.0",
                               "a=mid:\(section.mid)", "a=inactive"]
                }
            }
        }
        let cameraMID = video.first { !$0.sharing && (meeting == nil || $0.senderSSRC != nil) }?.section.mid
        return OfferAnswer(sdp: sdpLines(answer), remote: remote, cameraMID: cameraMID,
                           sharingMID: video.first(where: \.sharing)?.section.mid)
    }

    private static func selectVideo(_ sections: [OfferedMedia], bundle: Set<String>, audioPayloads: [UInt8],
                                    videoSSRC: UInt32?, profile: H264Profile, level configuredLevel: UInt8?, allowsDirectPresentation: Bool,
                                    meeting: MeetingAnswerOptions?) -> [VideoSelection] {
        let acceptsSharing = meeting.map { $0.receiveSharing && videoSSRC != nil } ?? allowsDirectPresentation
        var video: [VideoSelection] = [], cameraCount = 0, sharingSelected = false, primarySenderSelected = false
        for section in sections where section.kind == "video" && section.isRTP && bundle.contains(section.mid) {
            guard let direction = section.direction, direction != .inactive else { continue }
            let sharing = section.lines.contains("a=label:applicationsharing-video")
            if sharing {
                guard acceptsSharing, !sharingSelected else { continue }
                if meeting == nil, section.midExtension == nil, section.sourceIDs.isEmpty,
                   !section.lines.contains(where: { $0.hasPrefix("a=x-ssrc-range:") }) { continue }
            } else {
                guard videoSSRC != nil, cameraCount < (meeting?.cameraSections ?? 1) else { continue }
            }
            let availableSender = sharing ? meeting?.sharingSSRC : (primarySenderSelected ? nil : videoSSRC)
            for pt in section.payloads(for: "h264/90000") where !audioPayloads.contains(pt) {
                guard let levelID = h264ProfileLevel(section.formatParameters(pt) ?? "", configuredProfile: profile, configuredLevel: configuredLevel),
                      let level = UInt8(levelID.suffix(2), radix: 16) else { continue }
                let sender = direction != .sendOnly && level >= 31 ? availableSender : nil
                if meeting == nil, !sharing, direction != .sendOnly, sender == nil { continue }
                let localDirection = sender == nil ? OfferedMedia.Direction.receiveOnly : direction.reversed
                guard direction != .receiveOnly || sender != nil else { continue }
                let rtx = meeting?.receiveRTX == true && localDirection != .sendOnly ? section.rtxPayload(for: pt) : nil
                video.append(.init(section: section, primary: pt, rtx: rtx, profile: levelID,
                                   direction: localDirection, senderSSRC: sender, sharing: sharing))
                if sharing { sharingSelected = true }
                else { cameraCount += 1; primarySenderSelected = primarySenderSelected || sender != nil }
                break
            }
        }
        let primaryPayloads = Set(audioPayloads + video.map(\.primary))
        for index in video.indices {
            if let rtx = video[index].rtx, primaryPayloads.contains(rtx) { video[index].rtx = nil }
        }
        return video
    }
}

private struct VideoSelection {
    let section: OfferedMedia
    let primary: UInt8
    var rtx: UInt8?
    let profile: String
    let direction: OfferedMedia.Direction
    let senderSSRC: UInt32?
    let sharing: Bool
    var payloads: [UInt8] { [primary] + (rtx.map { [$0] } ?? []) }

    func answerLines(transport: [String], reducedSizeRTCP: Bool, advertiseReceiveLimits: Bool, cname: String) -> [String] {
        let level = min(UInt8(profile.suffix(2), radix: 16) ?? 31, 31)
        let localProfile = profile.prefix(4) + String(format: "%02x", level)
        var format = "profile-level-id=\(localProfile);packetization-mode=1"
        if advertiseReceiveLimits && direction != .sendOnly {
            // Use the same hardware receive limits as an outgoing meeting.
            let (size, rate) = profile.hasPrefix("64") ? (8160, 244_800) : (3600, 108_000)
            format += ";max-fs=\(size);max-mbps=\(rate);max-fps=3000"
        }
        var lines = section.localHeader(payloads: payloads, direction: direction) + transport + [
            "a=rtpmap:\(primary) H264/90000", "a=fmtp:\(primary) \(format)"
        ]
        for feedback in ["nack", "nack pli"] where section.feedback(feedback, payload: primary) {
            lines.append("a=rtcp-fb:\(primary) \(feedback)")
        }
        if let rtx { lines += ["a=rtpmap:\(rtx) rtx/90000", "a=fmtp:\(rtx) apt=\(primary)"] }
        if let id = section.midExtension { lines.append("a=extmap:\(id) urn:ietf:params:rtp-hdrext:sdes:mid") }
        if reducedSizeRTCP && section.lines.contains("a=rtcp-rsize") { lines.append("a=rtcp-rsize") }
        if sharing { lines.append("a=label:applicationsharing-video") }
        if let senderSSRC { lines += senderLines(ssrc: senderSSRC, track: sharing ? "sharing" : "camera", cname: cname) }
        return lines
    }
}

private func sdpLines(_ lines: [String]) -> String { lines.joined(separator: "\r\n") + "\r\n" }

private func senderLines(ssrc: UInt32, track: String, cname: String) -> [String] {
    ["a=ssrc:\(ssrc) cname:\(cname)", "a=ssrc:\(ssrc) msid:\(cname) \(track)", "a=msid:\(cname) \(track)"]
}

private struct OfferedMedia {
    typealias Direction = RTCMediaDirection
    let fields: [String]
    let lines: [String]
    let mid: String
    let port: UInt16
    let direction: Direction?
    var kind: String { fields[0] }
    var bundleOnly: Bool { lines.contains("a=bundle-only") }
    var sourceIDs: Set<UInt32> {
        Set(lines.compactMap { line in
            guard line.hasPrefix("a=ssrc:"), let value = line.dropFirst(7).split(separator: " ").first else { return nil }
            return UInt32(value)
        })
    }
    var isRTP: Bool {
        (port != 0 || bundleOnly) && fields[2] == "UDP/TLS/RTP/SAVPF" && lines.contains("a=rtcp-mux")
    }
    var isSCTP: Bool {
        guard (port != 0 || bundleOnly), kind == "application", fields[2] == "UDP/DTLS/SCTP",
              fields[3] == "webrtc-datachannel", direction == .sendReceive else { return false }
        let ports = lines.filter { $0.hasPrefix("a=sctp-port:") }
        return ports.count == 1 && ports.first.flatMap { UInt16($0.dropFirst(12)) }.map { $0 > 0 } == true
    }
    var midExtension: UInt8? {
        let ids = lines.compactMap { line -> UInt8? in
            guard line.hasPrefix("a=extmap:"), line.hasSuffix(" urn:ietf:params:rtp-hdrext:sdes:mid"),
                  let id = UInt8(line.dropFirst(9).split(separator: " ").first ?? ""), (1...14).contains(id) else { return nil }
            return id
        }
        return ids.count == 1 ? ids.first : nil
    }
    init(_ section: [String], inheriting direction: Direction) throws {
        let fields = section[0].dropFirst(2).split(separator: " ").map(String.init)
        let mids = section.filter { $0.hasPrefix("a=mid:") }
        guard fields.count >= 4, let port = UInt16(fields[1]), fields.allSatisfy({ field in
            field.utf8.count <= 128 && field.utf8.allSatisfy { (33...126).contains($0) }
        }), mids.count == 1, let mid = mids.first.map({ String($0.dropFirst(6)) }), (1...16).contains(mid.utf8.count),
              mid.utf8.allSatisfy({ (48...57).contains($0) || (65...90).contains($0) || (97...122).contains($0) || $0 == 45 || $0 == 95 }) else {
            throw SwiftRTCError("Invalid media section in the SDP offer.")
        }
        let lines = Array(section.dropFirst())
        self.fields = fields; self.port = port; self.mid = mid; self.lines = lines
        self.direction = try? Direction.parse(lines, inheriting: direction)
    }

    func payload(for codec: String) -> UInt8? { payloads(for: codec).first }
    func payloads(for codec: String) -> [UInt8] {
        fields.dropFirst(3).compactMap(UInt8.init).filter { pt in
            let mappings = lines.filter { $0.hasPrefix("a=rtpmap:\(pt) ") }
            return (96...127).contains(pt) && mappings.count == 1
                && mappings[0].lowercased() == "a=rtpmap:\(pt) " + codec
        }
    }
    func formatParameters(_ pt: UInt8) -> String? {
        let prefix = "a=fmtp:\(pt) "
        let matches = lines.filter { $0.hasPrefix(prefix) }
        return matches.count == 1 ? String(matches[0].dropFirst(prefix.count)) : nil
    }
    func rtxPayload(for primary: UInt8) -> UInt8? {
        let matching = payloads(for: "rtx/90000").filter { pt in
            formatParameters(pt)?.trimmingCharacters(in: .whitespaces) == "apt=\(primary)"
        }
        return matching.count == 1 ? matching.first : nil
    }
    func feedback(_ name: String, payload: UInt8) -> Bool {
        lines.contains("a=rtcp-fb:\(payload) \(name)") || lines.contains("a=rtcp-fb:* \(name)")
    }
    func mediaLine(port: String, formats: [String]) -> String {
        "m=" + ([kind, port, fields[2]] + formats).joined(separator: " ")
    }
    func localHeader(payloads: [UInt8], direction: Direction) -> [String] {
        [mediaLine(port: "9", formats: payloads.map(String.init)), "c=IN IP4 0.0.0.0",
         "a=mid:\(mid)", "a=\(direction.rawValue)", "a=rtcp-mux"]
    }
    func filtered(keeping payloads: [UInt8], direction: Direction? = nil) -> [String] {
        let kept = Set(payloads.map(String.init))
        let prefixes = ["a=rtpmap:", "a=fmtp:", "a=rtcp-fb:"]
        return [mediaLine(port: fields[1], formats: payloads.map(String.init))] + lines.filter { line in
            if let prefix = prefixes.first(where: { line.hasPrefix($0) }) {
                guard let pt = line.dropFirst(prefix.count).split(separator: " ").first else { return false }
                return kept.contains(String(pt)) || (pt == "*" && prefix == "a=rtcp-fb:")
            }
            if line.hasPrefix("a=extmap:") {
                let fields = line.dropFirst("a=extmap:".count).split(separator: " ")
                return fields.count == 2 && fields[1] == "urn:ietf:params:rtp-hdrext:sdes:mid"
                    && fields.first.flatMap { UInt8($0) }.map { (1...14).contains($0) } == true
            }
            if direction != nil && Direction.allCases.contains(where: { line == "a=" + $0.rawValue }) { return false }
            return true
        } + (direction.map { ["a=" + $0.rawValue] } ?? [])
    }
}
