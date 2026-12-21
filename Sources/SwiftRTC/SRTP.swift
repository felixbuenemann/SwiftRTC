// Ported from the user-owned WatchGPT SwiftRTC stack (5c0d1044f9a6).
// Teamz changes and provenance are documented in docs/rtc.md.
import Foundation
import CryptoKit

/// RFC 7714 AES-GCM SRTP/SRTCP. A context belongs to exactly one direction.
final class RTCSRTP {
    /// Existing receive contract for a complete SRTP/SRTCP UDP payload.
    static let maximumIncomingDatagramBytes = 2000
    /// Largest possible RTP payload after the minimum 12-byte header and GCM tag.
    /// CSRCs, extensions and padding can only reduce this bound.
    static let maximumIncomingRTPPayloadBytes = maximumIncomingDatagramBytes - 12 - 16
    struct Audio {
        let payload: Data
        let timestamp: UInt32
        let sequence: UInt64
        let ssrc: UInt32
        let payloadType: UInt8
        var marker: Bool = false
        var extensions: [UInt8: Data] = [:]
        var contributingSources = Data()
    }
    /// Numeric receive stages only; no source identifiers or packet contents.
    struct ReceiveStatistics {
        var authenticated: UInt64 = 0
        var rejected: UInt64 = 0
        var authenticationFailures: UInt64 = 0
        var replayDrops: UInt64 = 0
        var malformedPackets: UInt64 = 0
        var ssrcBudgetDrops: UInt64 = 0
    }
    private enum Rejection { case malformed, authentication, replay, ssrcBudget, none }
    private(set) var receiveStatistics = ReceiveStatistics()
    private let audioKey: SymmetricKey
    private let controlKey: SymmetricKey
    private let audioSalt: Data
    private let controlSalt: Data
    private var audioReplay: [UInt32: RTCReplayWindow] = [:]
    // Retired streams keep anti-replay high-water marks until the key changes.
    // If this bounded ledger fills, active entries are retained rather than forgotten.
    private var retiredRTP: [UInt32: UInt64] = [:]
    private static let maximumRetiredSources = 4096
    private var retiredRTCP: [UInt32: UInt64] = [:]
    static let defaultActiveSources = 32
    private let maximumActiveSources: Int
    private var controlReplay: [UInt32: RTCReplayWindow] = [:]
    private var nextControlIndex: UInt32 = 0

    init(masterKey: Data, masterSalt: Data, maximumActiveSources: Int = RTCSRTP.defaultActiveSources) throws {
        guard (Self.defaultActiveSources...RTCVideoReceiveCapacity.maximumAuthenticatedSources).contains(maximumActiveSources),
              [16, 32].contains(masterKey.count), masterSalt.count == 12 else {
            throw SwiftRTCError("Unsupported SRTP key material.")
        }
        self.maximumActiveSources = maximumActiveSources
        audioKey = SymmetricKey(data: try Self.derive(masterKey, salt: masterSalt, label: 0, count: masterKey.count))
        audioSalt = try Self.derive(masterKey, salt: masterSalt, label: 2, count: 12)
        controlKey = SymmetricKey(data: try Self.derive(masterKey, salt: masterSalt, label: 3, count: masterKey.count))
        controlSalt = try Self.derive(masterKey, salt: masterSalt, label: 5, count: 12)
    }
    // Internal entry point for the independent RFC 7714 session-key test vectors.
    init(sessionKey: Data, sessionSalt: Data) throws {
        guard [16, 32].contains(sessionKey.count), sessionSalt.count == 12 else { throw SwiftRTCError("Invalid SRTP session keys.") }
        maximumActiveSources = Self.defaultActiveSources
        audioKey = SymmetricKey(data: sessionKey); controlKey = audioKey
        audioSalt = sessionSalt; controlSalt = sessionSalt
    }
    static func derive(_ master: Data, salt: Data, label: UInt8, count: Int) throws -> Data {
        guard [16,32].contains(master.count), salt.count <= 14, count > 0, count <= 32 else { throw SwiftRTCError("Invalid SRTP derivation.") }
        var input = Data(repeating: 0, count: 16); input.replaceSubrange(0..<salt.count, with: salt); input[7] ^= label
        var result = Data()
        for round in 0..<((count + 15) / 16) {
            input.rtcSet16(round, at: 14)
            result.append(try RTCCrypto.aesBlock(key: master, block: input))
        }
        return Data(result.prefix(count))
    }
    private func nonce(salt: Data, ssrc: UInt32, index: UInt64, control: Bool) -> Data {
        // Both initializers require or derive a 12-byte salt. XOR the RFC 7714
        // fields directly into one copy instead of allocating an intermediate vector.
        var result = Data(salt)
        result.withUnsafeMutableBytes { (bytes: UnsafeMutableRawBufferPointer) in
            for offset in 0..<4 { bytes[2 + offset] ^= UInt8(truncatingIfNeeded: ssrc >> (24 - offset * 8)) }
            let count = control ? 4 : 6
            for offset in 0..<count { bytes[12 - count + offset] ^= UInt8(truncatingIfNeeded: index >> ((count - 1 - offset) * 8)) }
        }
        return result
    }
    struct HeaderExtensions {
        fileprivate let encoded: Data
        var count: Int { encoded.count }

        init(_ extensions: [UInt8: Data]) throws {
            var body = Data()
            for (id, value) in extensions.sorted(by: { $0.key < $1.key }) {
                guard (1...14).contains(id), (1...16).contains(value.count) else { throw SwiftRTCError("Invalid RTP header extension.") }
                body.append((id << 4) | UInt8(value.count - 1)); body.append(value)
            }
            guard !body.isEmpty else { encoded = Data(); return }
            body.append(Data(repeating: 0, count: (4 - body.count % 4) % 4))
            var encoded = Data()
            encoded.rtc16(0xbede); encoded.rtc16(UInt16(body.count / 4)); encoded.append(body)
            self.encoded = encoded
        }
    }

    func protectAudio(payload: Data, payloadType: UInt8, ssrc: UInt32, timestamp: UInt32, index: UInt64,
                      marker: Bool = false, extensions: HeaderExtensions? = nil, contributingSources: [UInt32] = []) throws -> Data {
        guard payload.count <= 1400, payloadType <= 127, index < (UInt64(1) << 48), contributingSources.count <= 15 else {
            throw SwiftRTCError("Invalid outgoing RTP packet.")
        }
        let hasExtensions = (extensions?.count ?? 0) > 0
        let flags: UInt8 = hasExtensions ? 0x90 : 0x80
        var header = Data([flags | UInt8(contributingSources.count), payloadType | (marker ? 0x80 : 0)])
        header.rtc16(UInt16(truncatingIfNeeded: index)); header.rtc32(timestamp); header.rtc32(ssrc)
        for source in contributingSources { header.rtc32(source) }
        if let extensions, hasExtensions { header.append(extensions.encoded) }
        return header + (try RTCCrypto.seal(payload, key: audioKey, nonce: nonce(salt: audioSalt, ssrc: ssrc, index: index, control: false), aad: header))
    }
    func retireRTP(ssrc: UInt32) {
        guard let window = audioReplay[ssrc], let highest = window.highest,
              retiredRTP[ssrc] != nil || retiredRTP.count < Self.maximumRetiredSources else { return }
        retiredRTP[ssrc] = max(retiredRTP[ssrc] ?? 0, highest)
        audioReplay.removeValue(forKey: ssrc)
    }
    private func initialAudioReplay(for ssrc: UInt32) -> RTCReplayWindow {
        if let highest = retiredRTP[ssrc] { return RTCReplayWindow(retiredThrough: highest) }
        return RTCReplayWindow(capacity: 1024)
    }
    func unprotectAudio(_ packet: Data) throws -> Audio? {
        var rejection = Rejection.malformed
        defer {
            switch rejection {
            case .none: break
            case .malformed: receiveStatistics.malformedPackets &+= 1
            case .authentication: receiveStatistics.authenticationFailures &+= 1
            case .replay: receiveStatistics.replayDrops &+= 1
            case .ssrcBudget: receiveStatistics.ssrcBudgetDrops &+= 1
            }
            if rejection != .none { receiveStatistics.rejected &+= 1 }
        }
        guard packet.count >= 28, packet.count <= Self.maximumIncomingDatagramBytes else { return nil }
        var reader = RTCReader(packet)
        let flags = try reader.u8(), payloadFlags = try reader.u8(), payloadType = payloadFlags & 127
        guard flags >> 6 == 2 else { return nil }
        let sequence = try reader.u16(), timestamp = try reader.u32(), ssrc = try reader.u32()
        let contributorCount = Int(flags & 15)
        let contributors = contributorCount == 0 ? Data() : try reader.takeView(contributorCount * 4)
        var extensions: [UInt8: Data] = [:]
        if flags & 0x10 != 0 {
            let profile = try reader.u16(), words = Int(try reader.u16())
            var ext = RTCReader(try reader.take(words * 4))
            if profile == 0xbede {
                while ext.remaining > 0 {
                    let field = try ext.u8(), id = field >> 4
                    if field == 0 { continue }; if id == 15 { break }
                    guard id > 0, extensions[id] == nil else { return nil }
                    extensions[id] = try ext.take(Int(field & 15) + 1)
                }
            } else if profile & 0xfff0 == 0x1000 {
                while ext.remaining > 0 {
                    let id = try ext.u8(); if id == 0 { continue }
                    let size = Int(try ext.u8()); guard extensions[id] == nil else { return nil }
                    extensions[id] = try ext.take(size)
                }
            }
        }
        guard reader.remaining >= 16 else { return nil }
        guard audioReplay[ssrc] != nil || audioReplay.count < maximumActiveSources else { rejection = .ssrcBudget; return nil }
        let index: UInt64
        do {
            let replay = audioReplay[ssrc] ?? initialAudioReplay(for: ssrc)
            index = replay.extendedRTPIndex(sequence)
            guard replay.accepts(index) else { rejection = .replay; return nil }
        }
        let body = packet.dropFirst(reader.offset), header = packet.prefix(reader.offset)
        let plaintext: Data
        do { plaintext = try RTCCrypto.open(body, key: audioKey, nonce: nonce(salt: audioSalt, ssrc: ssrc, index: index, control: false), aad: header) }
        catch { rejection = .authentication; return nil }
        receiveStatistics.authenticated &+= 1
        audioReplay[ssrc, default: initialAudioReplay(for: ssrc)].commit(index)
        retiredRTP.removeValue(forKey: ssrc)
        var payload = plaintext
        if flags & 0x20 != 0 {
            guard let padding = payload.last, padding > 0, Int(padding) <= payload.count else { return nil }
            payload = Data(payload.dropLast(Int(padding)))
        }
        rejection = .none
        return Audio(payload: payload, timestamp: timestamp, sequence: index, ssrc: ssrc, payloadType: payloadType,
                     marker: payloadFlags & 0x80 != 0, extensions: extensions, contributingSources: contributors)
    }
    func protectControl(_ packet: Data) throws -> Data {
        guard packet.count >= 8, packet.count <= 1400, nextControlIndex < 0x7fff_ffff else { throw SwiftRTCError("Invalid RTCP packet.") }
        var reader = RTCReader(Data(packet.dropFirst(4))); let ssrc = try reader.u32()
        let index = nextControlIndex; nextControlIndex += 1
        var trailer = Data(); trailer.rtc32(index | 0x8000_0000)
        let header = Data(packet.prefix(8)), aad = header + trailer
        let encrypted = try RTCCrypto.seal(Data(packet.dropFirst(8)), key: controlKey,
            nonce: nonce(salt: controlSalt, ssrc: ssrc, index: UInt64(index), control: true), aad: aad)
        return header + encrypted + trailer
    }
    func retireRTCP(ssrc: UInt32) {
        guard let window = controlReplay[ssrc], let highest = window.highest,
              retiredRTCP[ssrc] != nil || retiredRTCP.count < Self.maximumRetiredSources else { return }
        retiredRTCP[ssrc] = max(retiredRTCP[ssrc] ?? 0, highest)
        controlReplay.removeValue(forKey: ssrc)
    }

    func unprotectControl(_ packet: Data) throws -> Data? {
        guard packet.count >= 28, packet.count <= Self.maximumIncomingDatagramBytes else { return nil }
        var id = RTCReader(Data(packet.dropFirst(4))); let ssrc = try id.u32()
        var tail = RTCReader(Data(packet.suffix(4))); let field = try tail.u32(), index = UInt64(field & 0x7fff_ffff)
        guard controlReplay[ssrc] != nil || controlReplay.count < maximumActiveSources else { return nil }
        var replay = controlReplay[ssrc] ?? retiredRTCP[ssrc].map { RTCReplayWindow(retiredThrough: $0, capacity: 64) } ?? RTCReplayWindow()
        guard replay.accepts(index) else { return nil }
        let encrypted = field & 0x8000_0000 != 0
        let header = Data(packet.prefix(8)), trailer = Data(packet.suffix(4))
        let ciphertext = encrypted ? Data(packet.dropFirst(8).dropLast(4)) : Data(packet.dropLast(4).suffix(16))
        let aad = encrypted ? header + trailer : Data(packet.dropLast(20)) + trailer
        let plaintext: Data
        do { plaintext = try RTCCrypto.open(ciphertext, key: controlKey,
            nonce: nonce(salt: controlSalt, ssrc: ssrc, index: index, control: true), aad: aad) }
        catch { return nil }
        replay.commit(index); controlReplay[ssrc] = replay
        retiredRTCP.removeValue(forKey: ssrc)
        return encrypted ? header + plaintext : Data(packet.dropLast(20))
    }
}
