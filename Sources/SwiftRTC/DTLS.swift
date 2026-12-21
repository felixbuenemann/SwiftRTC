// Ported from the user-owned WatchGPT SwiftRTC stack (5c0d1044f9a6).
// Teamz changes and provenance are documented in docs/rtc.md.
import Foundation
import CryptoKit
import Security

/// Experimental DTLS 1.2 endpoint, RFC 6347/7627/5764. The deliberately limited
/// cipher suites use ECDHE with AES-128-GCM/SHA-256 and EMS. P-256 and P-384 are
/// offered for both key agreement and the peer's certificate key: Teams media
/// ends the session, without a DTLS reply, when P-384 is not offered.
/// Socket-free: its owner supplies datagrams and monotonic millisecond deadlines.
final class RTCDTLS {
    enum Role { case client, server }
    private struct Record { let type: UInt8; let epoch: UInt16; let plaintext: Data }
    private struct Fragment {
        let type: UInt8
        var data: Data
        var present: [Bool]
        var remaining: Int
    }
    private let identity: RTCIdentity
    private let peerFingerprint: Data
    private let omitALPN: Bool
    let role: Role
    private var started = false
    private var serverECDH: P256.KeyAgreement.PrivateKey?
    private var verifiedClientCertificate = false
    private var lastFinalReplay: UInt64?
    private var peerKey: SecKey?
    /// The local ECDHE public point and shared secret for the curve the peer selected.
    private var keyShare: (publicKey: Data, secret: Data)?
    private var clientRandom = Data(), serverRandom = Data(), cookie = Data()
    private var transcript = Data(), master = Data()
    private var writeKey: SymmetricKey?, readKey: SymmetricKey?
    private var writeIV = Data(), readIV = Data()
    private var plainSequence: UInt64 = 0, secureSequence: UInt64 = 0
    private var readReplay = RTCReplayWindow()
    private var messageSequence: UInt16 = 0, expectedPeerSequence: UInt16 = 0
    private var fragments: [UInt16: Fragment] = [:]
    private var lastFlight: [Record] = []
    private var retries = 0
    private var certificateRequested = false
    private var receivedServerHello = false, receivedKeyExchange = false
    private var waitingForFinished = false
    private(set) var connected = false
    private(set) var nextDeadline: UInt64?
    private(set) var keyingMaterial: Data?
    private(set) var srtpKeyLength = 16
    /// Diagnostic only: the peer's protocol choices as numeric identifiers
    /// (version, cipher suite, extension types, SRTP profile, certificate key
    /// kind and size, ECDHE curve, signature scheme). No keys or identities.
    private(set) var negotiationSummary: String?
    private(set) var output: [Data] = []
    private(set) var applicationData: [Data] = []
    var hasStarted: Bool { started }
    var hasServerHello: Bool { receivedServerHello }
    var hasPeerCertificate: Bool { peerKey != nil || connected }
    var diagnosticState: String {
        "started=\(started),hello=\(receivedServerHello),certificate=\(peerKey != nil),exchange=\(receivedKeyExchange),finished=\(waitingForFinished),connected=\(connected)"
    }

    init(identity: RTCIdentity, peerFingerprint: Data, omitALPN: Bool = false, role: Role = .client) throws {
        guard peerFingerprint.count == 32 else { throw SwiftRTCError("Missing DTLS peer fingerprint.") }
        self.identity = identity; self.peerFingerprint = peerFingerprint; self.omitALPN = omitALPN; self.role = role
    }
    func start(now: UInt64) throws {
        guard !started else { throw SwiftRTCError("DTLS already started.") }
        started = true
        // The owner starts us only after authenticated ICE nomination. The
        // server therefore waits for ClientHello on that validated route.
        guard role == .client else { nextDeadline = now + 1000; return }
        clientRandom = try RTCRandom.bytes(32)
        try sendHello(now: now)
    }
    func tick(now: UInt64) throws {
        guard let nextDeadline, now >= nextDeadline, !connected else { return }
        guard retries < 6 else { throw SwiftRTCError("DTLS handshake timed out.", isNetworkFailure: true) }
        retries += 1
        for record in lastFlight { try emit(record) }
        self.nextDeadline = now + min(4000, UInt64(1000) << retries)
    }
    func takeOutput() -> [Data] { defer { output.removeAll(keepingCapacity: true) }; return output }
    func takeApplicationData() -> [Data] { defer { applicationData.removeAll(keepingCapacity: true) }; return applicationData }

    func sendApplication(_ data: Data) throws {
        guard connected, data.count <= 1200 else { throw SwiftRTCError("DTLS data is unavailable or too large.") }
        try emit(Record(type: 23, epoch: 1, plaintext: data))
    }
    func close() throws {
        if connected { try emit(Record(type: 21, epoch: 1, plaintext: Data([1,0]))) }
        connected = false; nextDeadline = nil; master = Data(); keyingMaterial = nil
        serverECDH = nil; lastFlight = []
    }

    func receive(_ datagram: Data, now: UInt64) throws {
        guard started, datagram.count <= 2000 else { return }
        var reader = RTCReader(datagram)
        while reader.remaining >= 13 {
            let type = try reader.u8(), version = try reader.u16(), epoch = try reader.u16()
            let sequence = try reader.integer(6), length = Int(try reader.u16())
            guard [UInt16(0xfefd),0xfeff].contains(version), length <= reader.remaining else { return }
            let body = try reader.take(length)
            let plaintext: Data
            if epoch == 0 {
                guard !connected else { continue }
                plaintext = body
            } else if epoch == 1, let readKey, body.count >= 24, readReplay.accepts(sequence) {
                let explicit = Data(body.prefix(8))
                var aad = Data(); aad.rtc16(epoch); aad.rtcInteger(sequence, bytes: 6)
                aad.append(type); aad.rtc16(version); aad.rtc16(UInt16(body.count - 24))
                do { plaintext = try RTCCrypto.open(Data(body.dropFirst(8)), key: readKey, nonce: readIV + explicit, aad: aad) }
                catch { continue }
                readReplay.commit(sequence)
            } else { continue }
            switch type {
            case 20: break // The authenticated Finished, rather than CCS, authorizes use.
            case 21:
                if epoch == 1 || !connected { throw SwiftRTCError("The peer ended the DTLS handshake or connection.") }
            case 22: try receiveHandshake(plaintext, epoch: epoch, now: now)
            case 23:
                guard connected, epoch == 1 else { continue }
                guard applicationData.count < 64 else { throw SwiftRTCError("DTLS receive queue exhausted.") }
                applicationData.append(plaintext)
            default: break
            }
        }
    }

    private func handshake(_ type: UInt8, _ body: Data) throws -> Data {
        guard body.count <= 16384, messageSequence < UInt16.max else { throw SwiftRTCError("DTLS handshake limit exceeded.") }
        let result = Self.canonical(type: type, sequence: messageSequence, body: body)
        messageSequence += 1
        transcript.append(result)
        guard transcript.count <= 65536 else { throw SwiftRTCError("DTLS transcript too large.") }
        return result
    }
    private static func canonical(type: UInt8, sequence: UInt16, body: Data) -> Data {
        var header = Data([type]); header.rtc24(body.count); header.rtc16(sequence)
        header.rtc24(0); header.rtc24(body.count)
        return header + body
    }
    private func sendHello(now: UInt64) throws {
        func ext(_ type: UInt16, _ data: Data) -> Data {
            var result = Data(); result.rtc16(type); result.rtc16(UInt16(data.count)); return result + data
        }
        // P-256 then P-384, uncompressed points, ECDSA SHA-256/384 and RSA SHA-256
        // signatures, SRTP AES-256/128-GCM, EMS.
        var extensions = ext(10, Data([0,4,0,23,0,24])) + ext(11, Data([1,0])) +
            ext(13, Data([0,8,4,3,5,3,4,1,8,4])) + ext(14, Data([0,4,0,8,0,7,0]))
        if !omitALPN { extensions.append(ext(16, Data([0,7,6]) + Data("webrtc".utf8))) }
        extensions.append(ext(23, Data()))
        var hello = Data([0xfe,0xfd]); hello.append(clientRandom); hello.append(0)
        hello.append(UInt8(cookie.count)); hello.append(cookie)
        hello.append(contentsOf: [0,4,0xc0,0x2b,0xc0,0x2f,1,0]); hello.rtc16(UInt16(extensions.count)); hello.append(extensions)
        transcript = Data()
        try fly([Record(type: 22, epoch: 0, plaintext: handshake(1, hello))], now: now)
    }
    private func fly(_ records: [Record], now: UInt64) throws {
        lastFlight = records; retries = 0; nextDeadline = now + 1000
        for record in records { try emit(record) }
    }
    private func emit(_ record: Record) throws {
        guard output.count < 64 else { throw SwiftRTCError("DTLS send queue exhausted.") }
        let sequence = record.epoch == 0 ? plainSequence : secureSequence
        guard sequence < (UInt64(1) << 48) else { throw SwiftRTCError("DTLS key lifetime exceeded.") }
        if record.epoch == 0 { plainSequence += 1 } else { secureSequence += 1 }
        var epochSequence = Data(); epochSequence.rtc16(record.epoch); epochSequence.rtcInteger(sequence, bytes: 6)
        let body: Data
        if record.epoch == 1 {
            guard let writeKey else { throw SwiftRTCError("Missing DTLS write keys.") }
            var aad = epochSequence; aad.append(record.type); aad.rtc16(0xfefd); aad.rtc16(UInt16(record.plaintext.count))
            body = epochSequence + (try RTCCrypto.seal(record.plaintext, key: writeKey, nonce: writeIV + epochSequence, aad: aad))
        } else { body = record.plaintext }
        let version: UInt16 = record.epoch == 0 && record.type == 22 && record.plaintext.first == 1 ? 0xfeff : 0xfefd
        var header = Data([record.type]); header.rtc16(version); header.append(epochSequence); header.rtc16(UInt16(body.count))
        output.append(header + body)
    }

    private func receiveHandshake(_ data: Data, epoch: UInt16, now: UInt64) throws {
        var reader = RTCReader(data)
        while reader.remaining > 0 {
            let type = try reader.u8(), length = try reader.u24(), sequence = try reader.u16()
            let offset = try reader.u24(), count = try reader.u24(), bytes = try reader.take(count)
            guard length <= 16384, offset <= length, count <= length - offset else { throw SwiftRTCError("Invalid DTLS fragment.") }
            guard sequence >= expectedPeerSequence else {
                // DTLS has no explicit final-flight acknowledgement. A client
                // retry with a fresh record sequence must recover a lost server
                // Finished, without restarting or re-authorizing the session.
                if role == .server, connected, type == 20, epoch == 1,
                   lastFinalReplay.map({ now >= $0 && now - $0 >= 100 }) ?? true {
                    lastFinalReplay = now
                    for record in lastFlight { try emit(record) }
                }
                continue
            }
            guard sequence - expectedPeerSequence < 8, (type == 20) == (epoch == 1) else { continue }
            if fragments[sequence] == nil {
                guard fragments.values.reduce(0, { $0 + $1.data.count }) + length <= 32768 else { throw SwiftRTCError("DTLS fragment budget exhausted.") }
                fragments[sequence] = Fragment(type: type, data: Data(repeating: 0, count: length),
                    present: Array(repeating: false, count: length), remaining: length)
            }
            guard var fragment = fragments[sequence], fragment.type == type, fragment.data.count == length else {
                throw SwiftRTCError("Conflicting DTLS fragments.")
            }
            for index in 0..<count {
                let position = offset + index
                if fragment.present[position] {
                    guard fragment.data[position] == bytes[index] else { throw SwiftRTCError("Overlapping DTLS fragments disagree.") }
                } else {
                    fragment.data[position] = bytes[index]; fragment.present[position] = true; fragment.remaining -= 1
                }
            }
            fragments[sequence] = fragment
        }
        while let complete = fragments[expectedPeerSequence], complete.remaining == 0 {
            let sequence = expectedPeerSequence
            fragments.removeValue(forKey: sequence); expectedPeerSequence += 1
            try handleHandshake(type: complete.type, body: complete.data, sequence: sequence, now: now)
        }
    }
    private func handleHandshake(type: UInt8, body: Data, sequence: UInt16, now: UInt64) throws {
        if role == .server {
            try handleClientHandshake(type: type, body: body, sequence: sequence, now: now)
            return
        }
        if type == 3 { // HelloVerifyRequest is excluded from the handshake transcript.
            guard !receivedServerHello, cookie.isEmpty else { throw SwiftRTCError("Unexpected DTLS cookie exchange.") }
            var reader = RTCReader(body); _ = try reader.u16(); cookie = try reader.take(Int(reader.u8()))
            guard !cookie.isEmpty, reader.remaining == 0 else { throw SwiftRTCError("Invalid DTLS cookie.") }
            try sendHello(now: now); return
        }
        if type == 20 {
            guard waitingForFinished, body.count == 12 else { throw SwiftRTCError("Unexpected DTLS Finished.") }
            let expected = RTCCrypto.prf(secret: master, label: "server finished", seed: RTCCrypto.sha256(transcript), count: 12)
            // CryptoKit supplies constant-time authentication-code comparison.
            let comparisonKey = SymmetricKey(data: Data(repeating: 0, count: 32))
            let code = HMAC<SHA256>.authenticationCode(for: expected, using: comparisonKey)
            guard HMAC<SHA256>.isValidAuthenticationCode(code, authenticating: body, using: comparisonKey) else {
                throw SwiftRTCError("DTLS Finished authentication failed.")
            }
            connected = true; nextDeadline = nil
            keyingMaterial = RTCCrypto.prf(secret: master, label: "EXTRACTOR-dtls_srtp", seed: clientRandom + serverRandom, count: srtpKeyLength * 2 + 24)
            master = Data(); lastFlight = []; transcript = Data(); keyShare = nil; peerKey = nil
            return
        }
        guard !waitingForFinished, !connected else { throw SwiftRTCError("Unexpected DTLS renegotiation.") }
        switch type {
        case 2: try serverHello(body)
        case 11: try serverCertificate(body)
        case 12: try serverKeyExchange(body)
        case 13:
            guard receivedKeyExchange else { throw SwiftRTCError("Unexpected certificate request.") }
            var reader = RTCReader(body)
            let types = try reader.take(Int(reader.u8()))
            var algorithms = RTCReader(try reader.take(Int(reader.u16())))
            var supported = false
            while algorithms.remaining > 0 { if try algorithms.u16() == 0x0403 { supported = true } }
            guard types.contains(64), supported else { throw SwiftRTCError("Peer requires an unsupported client signature.") }
            let names = Int(try reader.u16()); _ = try reader.take(names)
            guard reader.remaining == 0 else { throw SwiftRTCError("Invalid certificate request.") }
            certificateRequested = true
        case 14:
            guard body.isEmpty, receivedKeyExchange, peerKey != nil else { throw SwiftRTCError("Incomplete DTLS server flight.") }
        default: throw SwiftRTCError("Unsupported DTLS handshake message \(type).")
        }
        transcript.append(Self.canonical(type: type, sequence: sequence, body: body))
        guard transcript.count <= 65536 else { throw SwiftRTCError("DTLS transcript too large.") }
        if type == 14 { try clientFlight(now: now) }
    }
    private func serverHello(_ body: Data) throws {
        guard !receivedServerHello else { throw SwiftRTCError("Duplicate DTLS ServerHello.") }
        var reader = RTCReader(body)
        let version = try reader.u16()
        negotiationSummary = "version=" + String(version, radix: 16)
        guard version == 0xfefd else { throw SwiftRTCError("DTLS 1.2 is required.") }
        serverRandom = try reader.take(32); _ = try reader.take(Int(reader.u8()))
        let suite = try reader.u16()
        negotiationSummary! += ",suite=" + String(suite, radix: 16)
        guard [UInt16(0xc02b),0xc02f].contains(suite), try reader.u8() == 0 else { throw SwiftRTCError("Unsupported DTLS cipher suite.") }
        var extensions = RTCReader(try reader.take(Int(reader.u16())))
        guard reader.remaining == 0 else { throw SwiftRTCError("Invalid DTLS ServerHello.") }
        var seen: Set<UInt16> = [], ems = false, srtp = false
        while extensions.remaining > 0 {
            let type = try extensions.u16(), value = try extensions.take(Int(extensions.u16()))
            guard seen.insert(type).inserted else { throw SwiftRTCError("Duplicate DTLS extension.") }
            negotiationSummary! += ",ext\(type)" + (type == 14 && value.count == 5 ? "=\(value[value.startIndex + 3])" : "")
            if type == 23 { ems = value.isEmpty }
            if type == 14 {
                srtp = value == Data([0,2,0,7,0]) || value == Data([0,2,0,8,0])
                if value == Data([0,2,0,8,0]) { srtpKeyLength = 32 }
            }
            if type == 16 {
                guard !omitALPN, value == Data([0,7,6]) + Data("webrtc".utf8) else {
                    throw SwiftRTCError("Unexpected DTLS application protocol.")
                }
            }
        }
        guard ems, srtp else { throw SwiftRTCError("Peer must negotiate extended master secret and SRTP AES-GCM.") }
        receivedServerHello = true
    }
    private func serverCertificate(_ body: Data) throws {
        guard receivedServerHello, peerKey == nil else { throw SwiftRTCError("Unexpected DTLS certificate.") }
        var reader = RTCReader(body); let total = try reader.u24()
        guard total == reader.remaining else { throw SwiftRTCError("Invalid certificate list.") }
        let certificate = try reader.take(reader.u24())
        guard RTCCrypto.sha256(certificate) == peerFingerprint,
              let value = SecCertificateCreateWithData(nil, certificate as CFData), let key = SecCertificateCopyKey(value) else {
            throw SwiftRTCError("DTLS certificate does not match the authenticated SDP fingerprint.")
        }
        while reader.remaining > 0 { _ = try reader.take(reader.u24()) }
        if let attributes = SecKeyCopyAttributes(key) as? [CFString: Any] {
            let kind = (attributes[kSecAttrKeyType] as? String) == (kSecAttrKeyTypeRSA as String) ? "rsa" : "ec"
            negotiationSummary = (negotiationSummary ?? "") + ",certificate=\(kind)\(attributes[kSecAttrKeySizeInBits] as? Int ?? 0)"
        }
        peerKey = key
    }
    private func serverKeyExchange(_ body: Data) throws {
        guard receivedServerHello, let peerKey, !receivedKeyExchange else { throw SwiftRTCError("Unexpected DTLS key exchange.") }
        var reader = RTCReader(body)
        guard try reader.u8() == 3 else { throw SwiftRTCError("DTLS requires a named ECDH curve.") }
        let curve = try reader.u16()
        negotiationSummary = (negotiationSummary ?? "") + ",curve=\(curve)"
        guard [23, 24].contains(curve) else { throw SwiftRTCError("DTLS requires P-256 or P-384 ECDH.") }
        let key = try reader.take(Int(reader.u8())), parameterLength = reader.offset
        guard key.count == (curve == 23 ? 65 : 97) else { throw SwiftRTCError("Invalid ECDH point.") }
        let algorithm: SecKeyAlgorithm
        let scheme = try reader.u16()
        negotiationSummary! += ",signature=" + String(scheme, radix: 16)
        switch scheme {
        case 0x0403: algorithm = .ecdsaSignatureMessageX962SHA256
        case 0x0503: algorithm = .ecdsaSignatureMessageX962SHA384
        case 0x0401: algorithm = .rsaSignatureMessagePKCS1v15SHA256
        case 0x0804: algorithm = .rsaSignatureMessagePSSSHA256
        default: throw SwiftRTCError("Unsupported DTLS key signature.")
        }
        let signature = try reader.take(Int(reader.u16()))
        guard reader.remaining == 0,
              SecKeyVerifySignature(peerKey, algorithm,
                (clientRandom + serverRandom + Data(body.prefix(parameterLength))) as CFData, signature as CFData, nil) else {
            throw SwiftRTCError("DTLS server key signature failed.")
        }
        if curve == 23 {
            let own = P256.KeyAgreement.PrivateKey()
            let secret = try own.sharedSecretFromKeyAgreement(with: P256.KeyAgreement.PublicKey(x963Representation: key))
            keyShare = (own.publicKey.x963Representation, secret.withUnsafeBytes { Data($0) })
        } else {
            let own = P384.KeyAgreement.PrivateKey()
            let secret = try own.sharedSecretFromKeyAgreement(with: P384.KeyAgreement.PublicKey(x963Representation: key))
            keyShare = (own.publicKey.x963Representation, secret.withUnsafeBytes { Data($0) })
        }
        receivedKeyExchange = true
    }
    private func clientFlight(now: UInt64) throws {
        guard let keyShare else { throw SwiftRTCError("Missing DTLS ECDH key.") }
        var flight: [Record] = []
        if certificateRequested {
            var certificates = Data(); certificates.rtc24(identity.certificate.count + 3)
            certificates.rtc24(identity.certificate.count); certificates.append(identity.certificate)
            flight.append(Record(type: 22, epoch: 0, plaintext: try handshake(11, certificates)))
        }
        let publicKey = keyShare.publicKey, shared = keyShare.secret
        flight.append(Record(type: 22, epoch: 0, plaintext: try handshake(16, Data([UInt8(publicKey.count)]) + publicKey)))
        deriveKeys(shared: shared)
        if certificateRequested {
            let signature = try identity.key.signature(for: transcript).derRepresentation
            var body = Data([4,3]); body.rtc16(UInt16(signature.count)); body.append(signature)
            flight.append(Record(type: 22, epoch: 0, plaintext: try handshake(15, body)))
        }
        flight.append(Record(type: 20, epoch: 0, plaintext: Data([1])))
        let finished = RTCCrypto.prf(secret: master, label: "client finished", seed: RTCCrypto.sha256(transcript), count: 12)
        flight.append(Record(type: 22, epoch: 1, plaintext: try handshake(20, finished)))
        waitingForFinished = true
        try fly(flight, now: now)
    }

    private func deriveKeys(shared: Data) {
        master = RTCCrypto.prf(secret: shared, label: "extended master secret", seed: RTCCrypto.sha256(transcript), count: 48)
        let keys = RTCCrypto.prf(secret: master, label: "key expansion", seed: serverRandom + clientRandom, count: 40)
        let local = role == .client ? 0 : 16, peer = role == .client ? 16 : 0
        writeKey = SymmetricKey(data: keys.subdata(in: local..<(local + 16)))
        readKey = SymmetricKey(data: keys.subdata(in: peer..<(peer + 16)))
        writeIV = keys.subdata(in: (32 + local / 4)..<(36 + local / 4))
        readIV = keys.subdata(in: (32 + peer / 4)..<(36 + peer / 4))
    }

    private func handleClientHandshake(type: UInt8, body: Data, sequence: UInt16, now: UInt64) throws {
        guard !connected else { throw SwiftRTCError("Unexpected DTLS renegotiation.") }
        if type == 1 {
            guard clientRandom.isEmpty, sequence == 0 else { throw SwiftRTCError("Unexpected DTLS ClientHello.") }
            let extensions = try clientHello(body)
            transcript.append(Self.canonical(type: type, sequence: sequence, body: body))
            try serverFlight(extensions: extensions, now: now)
            return
        }
        guard receivedServerHello else { throw SwiftRTCError("Missing DTLS ClientHello.") }
        switch type {
        case 11:
            guard !receivedKeyExchange else { throw SwiftRTCError("Unexpected DTLS client certificate.") }
            try serverCertificate(body)
        case 16:
            guard let own = serverECDH, peerKey != nil, !receivedKeyExchange else { throw SwiftRTCError("Unexpected DTLS client key exchange.") }
            var reader = RTCReader(body)
            let point = try reader.take(Int(reader.u8()))
            guard point.count == 65, reader.remaining == 0 else { throw SwiftRTCError("Invalid DTLS client ECDH point.") }
            let shared = try own.sharedSecretFromKeyAgreement(with: P256.KeyAgreement.PublicKey(x963Representation: point))
            transcript.append(Self.canonical(type: type, sequence: sequence, body: body))
            deriveKeys(shared: shared.withUnsafeBytes { Data($0) })
            serverECDH = nil; receivedKeyExchange = true
            return
        case 15:
            guard receivedKeyExchange, let peerKey, !verifiedClientCertificate else { throw SwiftRTCError("Unexpected DTLS certificate verification.") }
            var reader = RTCReader(body)
            guard try reader.u16() == 0x0403 else { throw SwiftRTCError("Unsupported DTLS client signature.") }
            let signature = try reader.take(Int(reader.u16()))
            guard reader.remaining == 0,
                  SecKeyVerifySignature(peerKey, .ecdsaSignatureMessageX962SHA256, transcript as CFData, signature as CFData, nil) else {
                throw SwiftRTCError("DTLS client certificate signature failed.")
            }
            verifiedClientCertificate = true; waitingForFinished = true
        case 20:
            guard verifiedClientCertificate, waitingForFinished, body.count == 12 else { throw SwiftRTCError("Unexpected DTLS client Finished.") }
            let expected = RTCCrypto.prf(secret: master, label: "client finished", seed: RTCCrypto.sha256(transcript), count: 12)
            let comparisonKey = SymmetricKey(data: Data(repeating: 0, count: 32))
            let code = HMAC<SHA256>.authenticationCode(for: expected, using: comparisonKey)
            guard HMAC<SHA256>.isValidAuthenticationCode(code, authenticating: body, using: comparisonKey) else {
                throw SwiftRTCError("DTLS client Finished authentication failed.")
            }
            transcript.append(Self.canonical(type: type, sequence: sequence, body: body))
            let finished = RTCCrypto.prf(secret: master, label: "server finished", seed: RTCCrypto.sha256(transcript), count: 12)
            try fly([Record(type: 20, epoch: 0, plaintext: Data([1])),
                     Record(type: 22, epoch: 1, plaintext: try handshake(20, finished))], now: now)
            connected = true; nextDeadline = nil
            keyingMaterial = RTCCrypto.prf(secret: master, label: "EXTRACTOR-dtls_srtp", seed: clientRandom + serverRandom, count: srtpKeyLength * 2 + 24)
            master = Data(); transcript = Data(); peerKey = nil
            return
        default: throw SwiftRTCError("Unsupported DTLS client handshake message \(type).")
        }
        transcript.append(Self.canonical(type: type, sequence: sequence, body: body))
        guard transcript.count <= 65536 else { throw SwiftRTCError("DTLS transcript too large.") }
    }

    /// A deliberately narrow server: ECDHE/ECDSA P-256, AES-128-GCM, EMS and
    /// SRTP AEAD AES-GCM. Certificate signatures and ECDH use Apple providers.
    private func clientHello(_ body: Data) throws -> Data {
        var reader = RTCReader(body)
        guard try reader.u16() == 0xfefd else { throw SwiftRTCError("DTLS 1.2 is required.") }
        clientRandom = try reader.take(32)
        let session = Int(try reader.u8()); guard session <= 32 else { throw SwiftRTCError("Invalid DTLS session identifier.") }
        _ = try reader.take(session); _ = try reader.take(Int(reader.u8()))
        let suiteBytes = Int(try reader.u16())
        guard suiteBytes > 0, suiteBytes <= 256, suiteBytes % 2 == 0 else { throw SwiftRTCError("Invalid DTLS cipher list.") }
        var suitesReader = RTCReader(try reader.take(suiteBytes)), suites: Set<UInt16> = []
        while suitesReader.remaining > 0 { suites.insert(try suitesReader.u16()) }
        let compression = try reader.take(Int(reader.u8()))
        guard suites.contains(0xc02b), compression.contains(0) else { throw SwiftRTCError("Unsupported DTLS cipher or compression.") }
        var extensionReader = RTCReader(try reader.take(Int(reader.u16()))), values: [UInt16: Data] = [:]
        guard reader.remaining == 0 else { throw SwiftRTCError("Invalid DTLS ClientHello.") }
        while extensionReader.remaining > 0 {
            let type = try extensionReader.u16(), value = try extensionReader.take(Int(extensionReader.u16()))
            guard values.updateValue(value, forKey: type) == nil else { throw SwiftRTCError("Duplicate DTLS extension.") }
        }
        func vector16(_ type: UInt16) throws -> [UInt16] {
            guard let value = values[type] else { throw SwiftRTCError("Missing DTLS negotiation extension.") }
            var outer = RTCReader(value), vector = RTCReader(try outer.take(Int(outer.u16())))
            guard outer.remaining == 0, vector.remaining % 2 == 0 else { throw SwiftRTCError("Invalid DTLS negotiation vector.") }
            var items: [UInt16] = []
            while vector.remaining > 0 { items.append(try vector.u16()) }
            return items
        }
        guard values[23] == Data(), try vector16(10).contains(23), try vector16(13).contains(0x0403) else {
            throw SwiftRTCError("DTLS requires EMS and P-256 ECDSA/ECDH.")
        }
        guard let srtp = values[14] else { throw SwiftRTCError("Missing DTLS SRTP profile.") }
        var srtpReader = RTCReader(srtp), profiles = RTCReader(try srtpReader.take(Int(srtpReader.u16())))
        guard profiles.remaining > 0, profiles.remaining % 2 == 0 else { throw SwiftRTCError("Invalid DTLS SRTP profile list.") }
        var offered: Set<UInt16> = []
        while profiles.remaining > 0 { offered.insert(try profiles.u16()) }
        guard try srtpReader.u8() == 0, srtpReader.remaining == 0, offered.contains(7) || offered.contains(8) else {
            throw SwiftRTCError("DTLS requires SRTP AES-GCM without MKI.")
        }
        let profile: UInt16 = offered.contains(8) ? 8 : 7
        srtpKeyLength = profile == 8 ? 32 : 16
        func ext(_ type: UInt16, _ data: Data) -> Data {
            var result = Data(); result.rtc16(type); result.rtc16(UInt16(data.count)); return result + data
        }
        var selected = Data([0,2]); selected.rtc16(profile); selected.append(0)
        var response = ext(14, selected) + ext(23, Data())
        if let points = values[11] {
            guard points.count >= 2, Int(points[0]) == points.count - 1, points.dropFirst().contains(0) else { throw SwiftRTCError("DTLS requires uncompressed EC points.") }
            response.append(ext(11, Data([1,0])))
        }
        if let alpn = values[16], !omitALPN {
            var outer = RTCReader(alpn), protocols = RTCReader(try outer.take(Int(outer.u16())))
            guard outer.remaining == 0 else { throw SwiftRTCError("Invalid DTLS ALPN.") }
            var supported = false
            while protocols.remaining > 0 {
                let name = try protocols.take(Int(protocols.u8()))
                guard !name.isEmpty else { throw SwiftRTCError("Invalid DTLS ALPN protocol.") }
                supported = supported || name == Data("webrtc".utf8)
            }
            guard supported else { throw SwiftRTCError("Unsupported DTLS application protocol.") }
            response.append(ext(16, Data([0,7,6]) + Data("webrtc".utf8)))
        }
        if let renegotiation = values[0xff01] {
            guard renegotiation == Data([0]) else { throw SwiftRTCError("DTLS renegotiation is unsupported.") }
            response.append(ext(0xff01, Data([0])))
        } else if suites.contains(0x00ff) { response.append(ext(0xff01, Data([0]))) }
        negotiationSummary = "role=server,version=fefd,suite=c02b,srtp=\(profile),curve=23,signature=403"
        return response
    }

    private func serverFlight(extensions: Data, now: UInt64) throws {
        serverRandom = try RTCRandom.bytes(32)
        let own = P256.KeyAgreement.PrivateKey(); serverECDH = own
        var hello = Data([0xfe,0xfd]); hello.append(serverRandom); hello.append(contentsOf: [0,0xc0,0x2b,0])
        hello.rtc16(UInt16(extensions.count)); hello.append(extensions)
        var certificates = Data(); certificates.rtc24(identity.certificate.count + 3)
        certificates.rtc24(identity.certificate.count); certificates.append(identity.certificate)
        var parameters = Data([3,0,23,65]); parameters.append(own.publicKey.x963Representation)
        let signature = try identity.key.signature(for: clientRandom + serverRandom + parameters).derRepresentation
        var exchange = parameters; exchange.append(contentsOf: [4,3]); exchange.rtc16(UInt16(signature.count)); exchange.append(signature)
        let records = try [(UInt8(2), hello), (11, certificates), (12, exchange),
                           (13, Data([1,64,0,2,4,3,0,0])), (14, Data())].map {
            Record(type: 22, epoch: 0, plaintext: try handshake($0.0, $0.1))
        }
        receivedServerHello = true
        try fly(records, now: now)
    }
}
