import Foundation

package struct RTCPeerMediaAnswer: Sendable {
    package let id: UUID
    package let sdp: String
    package let peerHolding: Bool
    package let changesPresentation: Bool
    package let changesCamera: Bool
}

package struct RTCMediaDirectionUpdate: Sendable {
    package struct VideoReset: Sendable {
        package let mid: String
        package let generation: UInt64
    }

    package let audioInactive: Bool
    package let cameraSending: Bool
    package let cameraChanged: Bool
    package let presentationMID: String?
    package let presentationSource: UInt32?
    package var presentationSending: Bool { presentationSource != nil }
    package let videoResets: [VideoReset]
    package let presentationChanged: Bool
}

/// Updates the directions or a single video track while retaining the
/// transport and unrelated media of an established direct call.
struct RTCDirectionNegotiation {
    enum VideoKind: CaseIterable {
        case camera
        case presentation

        var label: String {
            switch self {
            case .camera: "main-video"
            case .presentation: "applicationsharing-video"
            }
        }

        func matches(_ section: [String]) -> Bool {
            guard section[0].hasPrefix("m=video ") else { return false }
            let labels = section.filter { $0.hasPrefix("a=label:") }
            return labels == ["a=label:" + label] || (self == .camera && labels.isEmpty)
        }
    }

    struct VideoUpdate {
        let kind: VideoKind
        let mid: String
        let video: RTCSDP.Video?

        var localDirection: RTCMediaDirection? {
            guard let video else { return nil }
            if video.canSend { return video.canReceive ? .sendReceive : .sendOnly }
            return video.canReceive ? .receiveOnly : nil
        }
    }

    private struct Description {
        let session: [String]
        let media: [[String]]
        let originIndex: Int
        let version: UInt64
        let rtp: [String: RTCMediaDirection]
        let setup: String

        init(_ text: String) throws {
            let (sessionLines, mediaSections) = try RTCSDP.splitSections(text)
            session = sessionLines
            media = mediaSections
            let origins = sessionLines.indices.filter { sessionLines[$0].hasPrefix("o=") }
            guard origins.count == 1, let index = origins.first else {
                throw SwiftRTCError("A media update needs an SDP origin.")
            }
            let fields = session[index].split(separator: " ")
            guard fields.count == 6, let version = UInt64(fields[2]) else {
                throw SwiftRTCError("Invalid SDP origin version.")
            }
            originIndex = index
            self.version = version
            let defaultDirection = try RTCMediaDirection.parse(session)
            var directions: [String: RTCMediaDirection] = [:]
            for section in media where Self.isActiveRTP(section) {
                guard let mid = Self.mid(section), directions[mid] == nil else {
                    throw SwiftRTCError("A media update needs unique RTP MIDs.")
                }
                directions[mid] = try RTCMediaDirection.parse(section, inheriting: defaultDirection)
            }
            rtp = directions
            let setupValues = Set((session + media.joined()).filter { $0.hasPrefix("a=setup:") })
            guard setupValues.count == 1, let value = setupValues.first else {
                throw SwiftRTCError("A media update needs a consistent DTLS role.")
            }
            setup = String(value.dropFirst(8))
        }

        func matchesTransport(of previous: Self, allowingStreamListChange: Bool = false) -> Bool {
            // Compare each section separately. A direction change can move
            // between session and RTP scope but cannot change other media.
            func stableLines(_ lines: [String], ignoreDirection: Bool) -> [String] {
                lines.compactMap { line -> String? in
                    if ignoreDirection && RTCMediaDirection.attribute(line) != nil { return nil }
                    if line.hasPrefix("o=") {
                        var fields = line.split(separator: " ").map(String.init)
                        guard fields.count == 6 else { return line }
                        fields[2] = ""
                        return fields.joined(separator: " ")
                    }
                    if line.hasPrefix("a=setup:") { return "a=setup:" }
                    return line
                }.sorted()
            }
            func stableSession(_ lines: [String]) -> [String] {
                stableLines(lines.filter { !allowingStreamListChange || !$0.hasPrefix("a=msid-semantic:") }, ignoreDirection: true)
            }
            guard stableSession(session) == stableSession(previous.session),
                  media.count == previous.media.count else { return false }
            let sessionDirectionChanged = (try? RTCMediaDirection.parse(session)) != (try? RTCMediaDirection.parse(previous.session))
            return zip(media, previous.media).allSatisfy { section, old in
                let activeRTP = Self.isActiveRTP(section)
                guard stableLines(section, ignoreDirection: activeRTP) == stableLines(old, ignoreDirection: activeRTP) else {
                    return false
                }
                if sessionDirectionChanged, !activeRTP, Self.isActive(section) {
                    return section.contains { RTCMediaDirection.attribute($0) != nil }
                }
                return true
            }
        }

        func sdp(version: UInt64, setup: String, directions: [String: RTCMediaDirection]) -> String {
            func transportRole(_ line: String) -> String {
                line.hasPrefix("a=setup:") ? "a=setup:\(setup)" : line
            }
            var lines = session.map(transportRole)
            var origin = lines[originIndex].split(separator: " ").map(String.init)
            origin[2] = String(version)
            lines[originIndex] = origin.joined(separator: " ")
            for section in media {
                var updated = section.map(transportRole)
                if Self.isActiveRTP(section), let mid = Self.mid(section), let direction = directions[mid] {
                    updated.removeAll { RTCMediaDirection.attribute($0) != nil }
                    updated.append("a=\(direction.rawValue)")
                }
                lines += updated
            }
            return lines.joined(separator: "\r\n") + "\r\n"
        }

        static func mid(_ section: [String]) -> String? {
            let fields = section.filter { $0.hasPrefix("a=mid:") }
            guard fields.count == 1, let line = fields.first, line.count > 6 else { return nil }
            return String(line.dropFirst(6))
        }

        static func isActive(_ section: [String]) -> Bool {
            section[0].split(separator: " ").dropFirst().first != "0" || section.contains("a=bundle-only")
        }

        private static func isActiveRTP(_ section: [String]) -> Bool {
            (section[0].hasPrefix("m=audio ") || section[0].hasPrefix("m=video ")) && isActive(section)
        }

        func videoIndex(mid: String) throws -> Int? {
            let indices = media.indices.filter { Self.mid(media[$0]) == mid }
            guard indices.count <= 1 else { throw SwiftRTCError("Duplicate video MID.") }
            return indices.first
        }

        func replacingVideo(mid: String, with section: [String]?) throws -> Description {
            let prefix = "a=group:BUNDLE "
            let groups = session.indices.filter { session[$0].hasPrefix(prefix) }
            guard groups.count == 1, let group = groups.first else {
                throw SwiftRTCError("A direct video update requires BUNDLE.")
            }
            var members = session[group].dropFirst(prefix.count).split(separator: " ").map(String.init)
            guard Set(members).count == members.count else { throw SwiftRTCError("Invalid video BUNDLE group.") }
            let index = try videoIndex(mid: mid)
            var updated = media
            if let index { updated.remove(at: index) }
            members.removeAll { $0 == mid }
            if let section {
                let consistentRole = section.map { $0.hasPrefix("a=setup:") ? "a=setup:" + setup : $0 }
                updated.insert(consistentRole, at: index ?? updated.endIndex)
                if Self.isActive(section) { members.append(mid) }
            }
            var lines = session
            lines[group] = prefix + members.joined(separator: " ")
            return try Description((lines + updated.joined()).joined(separator: "\r\n"))
        }

        func bundlesVideo(mid: String, with audioMID: String) -> Bool {
            let groups = session.filter { $0.hasPrefix("a=group:BUNDLE ") }
            guard groups.count == 1, let group = groups.first else { return false }
            let members = group.dropFirst("a=group:BUNDLE ".count).split(separator: " ")
            return members.first != Substring(mid) && members.contains(Substring(mid)) && members.contains(Substring(audioMID))
        }

        func rejectingVideo(mid: String) throws -> Description {
            guard let index = try videoIndex(mid: mid) else { throw SwiftRTCError("Missing video section.") }
            let fields = media[index][0].split(separator: " ").map(String.init)
            guard fields.count >= 4 else { throw SwiftRTCError("Invalid video section.") }
            let line = [fields[0], "0", fields[2], fields[3]].joined(separator: " ")
            return try replacingVideo(mid: mid, with: [line, "c=IN IP4 0.0.0.0", "a=mid:" + mid, "a=inactive"])
        }
    }

    private struct LocalVideoOffer {
        let kind: VideoKind
        let mid: String
        let description: Description
    }

    private struct RemoteUpdate {
        let peerVersion: UInt64
        let directions: [String: RTCMediaDirection]
        let video: VideoUpdate?
        let local: Description
        let peer: Description
    }

    private enum Pending {
        case localOffer(id: UUID, directions: [String: RTCMediaDirection], video: LocalVideoOffer?)
        case remoteAnswer(id: UUID, update: RemoteUpdate)

        var id: UUID {
            switch self {
            case .localOffer(let id, _, _), .remoteAnswer(let id, _): id
            }
        }
    }

    private var local: Description
    private var peer: Description
    private let peerRole: String
    private let audioMID: String
    private var baseline: [String: RTCMediaDirection]
    private var videoMIDs: [VideoKind: String] = [:]
    private var localVersion: UInt64
    private var peerVersion: UInt64
    private var pending: Pending?

    var pendingVideo: RTCSDP.Video? {
        guard case .remoteAnswer(_, let update) = pending else { return nil }
        return update.video?.video
    }

    init(local: String, peer: String, audioMID: String, cameraMID: String?, presentationMID: String?) throws {
        self.audioMID = audioMID
        videoMIDs[.camera] = cameraMID
        videoMIDs[.presentation] = presentationMID
        self.local = try Description(local)
        self.peer = try Description(peer)
        localVersion = self.local.version
        peerVersion = self.peer.version
        switch self.peer.setup {
        case "actpass", "passive": peerRole = "passive"
        case "active": peerRole = "active"
        default: throw SwiftRTCError("Unsupported established DTLS role.")
        }
        let peerRTP = self.peer.rtp
        baseline = self.local.rtp.reduce(into: [:]) { result, item in
            if let remote = peerRTP[item.key] { result[item.key] = item.value.intersection(remote.reversed) }
        }
        guard baseline[audioMID] != nil else { throw SwiftRTCError("An established audio section is needed to change media directions.") }
        if cameraMID == nil {
            // An answer may have declined the only camera m-line. Its MID
            // remains available for a later camera offer at the same index.
            let cameras = self.peer.media.filter { VideoKind.camera.matches($0) && Description.isActive($0) }
            if cameras.count == 1, let mid = cameras.first.flatMap(Description.mid),
               let index = try self.local.videoIndex(mid: mid), self.local.media[index][0].hasPrefix("m=video "),
               !Description.isActive(self.local.media[index]) {
                videoMIDs[.camera] = mid
            }
        }
    }

    mutating func makeOffer(holding: Bool) throws -> (id: UUID, sdp: String) {
        guard pending == nil else { throw SwiftRTCError("A media update is already pending.") }
        let offered = holding ? baseline.mapValues { _ in .inactive } : baseline
        let id = UUID()
        try advanceLocalVersion()
        pending = .localOffer(id: id, directions: offered, video: nil)
        return (id, local.sdp(version: localVersion, setup: "actpass", directions: offered))
    }

    mutating func makeVideoOffer(kind: VideoKind, sending: Bool, current: [String: RTCMediaDirection],
                                        makeSection: (String) -> [String]) throws -> (id: UUID, sdp: String) {
        guard pending == nil else { throw SwiftRTCError("A media update is already pending.") }
        let mid: String
        let description: Description
        if sending {
            let occupied = Set((local.media + peer.media).compactMap(Description.mid))
            guard let available = videoMIDs[kind] ?? (0..<32).lazy.map(String.init).first(where: { !occupied.contains($0) }) else {
                throw SwiftRTCError("No direct video media identifier is available.")
            }
            mid = available
            description = try local.replacingVideo(mid: mid, with: makeSection(mid))
        } else {
            guard let existing = videoMIDs[kind], kind == .camera || baseline[existing]?.sends == true else {
                throw SwiftRTCError("No direct video track is active.")
            }
            mid = existing
            description = local
        }
        var offered = baseline
        for (mid, direction) in current where offered[mid] != nil { offered[mid] = direction }
        if sending {
            offered[mid] = kind == .camera ? .sendReceive : .sendOnly
        } else {
            offered[mid] = kind == .camera && offered[mid]?.receives == true ? .receiveOnly : .inactive
        }
        let id = UUID()
        try advanceLocalVersion()
        pending = .localOffer(id: id, directions: offered, video: .init(kind: kind, mid: mid, description: description))
        return (id, description.sdp(version: localVersion, setup: "actpass", directions: offered))
    }

    mutating func cancelUpdate(id: UUID) {
        if pending?.id == id { pending = nil }
    }

    mutating func applyAnswer(_ sdp: String, id: UUID,
                              readVideo: (VideoKind, String, [String]) throws -> RTCSDP.Video
    ) throws -> (directions: [String: RTCMediaDirection], video: VideoUpdate?) {
        guard case .localOffer(let pendingID, let offeredDirections, let offeredVideo) = pending, pendingID == id else {
            throw SwiftRTCError("Unexpected media update answer.")
        }
        let answer: Description
        var videoUpdate: VideoUpdate?
        var nextLocal = local
        if let offeredVideo {
            let mid = offeredVideo.mid
            answer = try Description(sdp)
            guard answer.version > peerVersion, answer.setup == peerRole,
                  let index = try answer.videoIndex(mid: mid),
                  index == (try offeredVideo.description.videoIndex(mid: mid)),
                  answer.media[index][0].hasPrefix("m=video "),
                  try answer.replacingVideo(mid: mid, with: nil)
                    .matchesTransport(of: peer.replacingVideo(mid: mid, with: nil), allowingStreamListChange: true) else {
                throw SwiftRTCError("The video answer changes the existing SDP transport.")
            }
            let section = answer.media[index]
            if let remoteDirection = answer.rtp[mid], remoteDirection != .inactive {
                guard offeredVideo.kind.matches(section), answer.bundlesVideo(mid: mid, with: audioMID),
                      let offeredDirection = offeredDirections[mid],
                      remoteDirection.reversed.intersection(offeredDirection) == remoteDirection.reversed,
                      let localIndex = try offeredVideo.description.videoIndex(mid: mid) else {
                    throw SwiftRTCError("The video answer exceeds the offered directions or changes the BUNDLE transport.")
                }
                let video = try readVideo(offeredVideo.kind, mid, offeredVideo.description.media[localIndex])
                videoUpdate = .init(kind: offeredVideo.kind, mid: mid, video: video)
                nextLocal = offeredVideo.description
            } else {
                videoUpdate = .init(kind: offeredVideo.kind, mid: mid, video: nil)
                nextLocal = try offeredVideo.description.rejectingVideo(mid: mid)
                if Description.isActive(section) {
                    // Keep the accepted, inactive m-line in both templates.
                    nextLocal = try Description(offeredVideo.description.sdp(
                        version: localVersion, setup: local.setup, directions: [mid: .inactive]))
                }
            }
        } else {
            answer = try validatedPeerDescription(sdp, setup: peerRole)
        }
        var directions: [String: RTCMediaDirection] = [:]
        for (mid, offered) in offeredDirections {
            if mid == videoUpdate?.mid, videoUpdate?.video == nil {
                directions[mid] = .inactive
                continue
            }
            guard let remote = answer.rtp[mid], remote.reversed.intersection(offered) == remote.reversed else {
                throw SwiftRTCError("The SDP answer exceeds the offered media directions.")
            }
            directions[mid] = remote.reversed
        }
        if let videoUpdate { installVideo(videoUpdate, local: nextLocal, peer: answer) }
        for mid in videoMIDs.values where baseline[mid] == nil { directions[mid] = .inactive }
        peerVersion = answer.version
        self.pending = nil
        return (directions, videoUpdate)
    }

    mutating func prepareAnswer(_ sdp: String, holding: Bool, cameraSending: Bool? = nil,
        allowedVideoChanges: Set<VideoKind> = [],
        makeVideoAnswer: ((VideoKind, String, [String], RTCMediaDirection) throws -> (section: [String], video: RTCSDP.Video?))? = nil
    ) throws -> RTCPeerMediaAnswer {
        guard pending == nil else { throw SwiftRTCError("A media update is already pending.") }
        let offer = try Description(sdp)
        guard offer.version > peerVersion, offer.setup == "actpass" else {
            throw SwiftRTCError("The media update has a stale version or an unexpected DTLS role.")
        }
        var local = self.local
        var nextPeer = peer
        var videoUpdate: VideoUpdate?
        var allowedDirections = baseline
        if !offer.matchesTransport(of: peer) {
            guard let makeVideoAnswer else {
                throw SwiftRTCError("The media update changes the existing SDP transport.")
            }
            let (kind, mid, section) = try changedVideo(in: offer, allowed: allowedVideoChanges)
            let answer = try makeVideoAnswer(kind, mid, section, offer.rtp[mid] ?? .inactive)
            local = try local.replacingVideo(mid: mid, with: answer.section)
            nextPeer = offer
            let update = VideoUpdate(kind: kind, mid: mid, video: answer.video)
            allowedDirections[mid] = update.localDirection
            videoUpdate = update
        }
        let cameraMID = videoUpdate?.kind == .camera ? videoUpdate?.mid : videoMIDs[.camera]
        if cameraSending == false, let cameraMID, let allowed = allowedDirections[cameraMID] {
            allowedDirections[cameraMID] = allowed.intersection(.receiveOnly)
        }
        var directions: [String: RTCMediaDirection] = [:]
        for (mid, allowed) in allowedDirections {
            guard let remote = offer.rtp[mid] else { throw SwiftRTCError("The SDP offer removed negotiated media.") }
            directions[mid] = holding ? .inactive : allowed.intersection(remote.reversed)
        }
        for mid in videoMIDs.values where allowedDirections[mid] == nil { directions[mid] = .inactive }
        if let mid = videoUpdate?.mid, allowedDirections[mid] == nil { directions[mid] = .inactive }
        try advanceLocalVersion()
        let id = UUID()
        pending = .remoteAnswer(id: id, update: .init(peerVersion: offer.version, directions: directions,
                                                       video: videoUpdate, local: local, peer: nextPeer))
        let role = peerRole == "active" ? "passive" : "active"
        return .init(id: id, sdp: local.sdp(version: localVersion, setup: role, directions: directions),
                     peerHolding: offer.rtp[audioMID] == .inactive, changesPresentation: videoUpdate?.kind == .presentation,
                     changesCamera: videoUpdate?.kind == .camera)
    }

    mutating func commitAnswer(id: UUID) throws -> (directions: [String: RTCMediaDirection], video: VideoUpdate?) {
        guard case .remoteAnswer(let pendingID, let update) = pending, pendingID == id else {
            throw SwiftRTCError("Unexpected media update confirmation.")
        }
        peerVersion = update.peerVersion
        if let video = update.video {
            installVideo(video, local: update.local, peer: update.peer)
        }
        pending = nil
        return (update.directions, update.video)
    }

    private mutating func installVideo(_ update: VideoUpdate, local: Description, peer: Description) {
        self.local = local
        self.peer = peer
        videoMIDs[update.kind] = update.mid
        baseline[update.mid] = update.localDirection
    }

    private func changedVideo(in offer: Description, allowed: Set<VideoKind>) throws -> (VideoKind, String, [String]) {
        for kind in VideoKind.allCases where allowed.contains(kind) {
            let knownMID = videoMIDs[kind]
            // A new track is appended. An existing track keeps its MID and
            // position even if a peer stopped it with a rejected m-line.
            let candidate = knownMID ?? offer.media.last.flatMap { kind.matches($0) ? Description.mid($0) : nil }
            guard let mid = candidate, let index = try offer.videoIndex(mid: mid),
                  offer.media[index][0].hasPrefix("m=video ") else { continue }
            let previousIndex = try peer.videoIndex(mid: mid)
            guard (knownMID != nil || previousIndex == nil), index == (previousIndex ?? peer.media.endIndex),
                  try offer.replacingVideo(mid: mid, with: nil)
                    .matchesTransport(of: peer.replacingVideo(mid: mid, with: nil), allowingStreamListChange: true) else { continue }
            let section = offer.media[index]
            guard !Description.isActive(section) || (kind.matches(section) && offer.bundlesVideo(mid: mid, with: audioMID)) else { continue }
            return (kind, mid, section)
        }
        throw SwiftRTCError("A direct video update must preserve the existing media and transport.")
    }

    private func validatedPeerDescription(_ sdp: String, setup: String) throws -> Description {
        let value = try Description(sdp)
        guard value.version > peerVersion, value.setup == setup, value.matchesTransport(of: peer) else {
            throw SwiftRTCError("The media update is stale or changes the existing SDP transport.")
        }
        return value
    }

    private mutating func advanceLocalVersion() throws {
        guard localVersion < UInt64.max else { throw SwiftRTCError("The SDP origin version is exhausted.") }
        localVersion += 1
    }
}
