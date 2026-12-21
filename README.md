# SwiftRTC

A WebRTC engine in Swift for Apple platforms, with no libwebrtc, Rust or JavaScript.
Apple's CryptoKit, CommonCrypto and Security frameworks supply the cryptography. It
carries Opus audio, H.264 video and a data channel over one bundled UDP transport.

The engine is socket-free: `RTCSession` takes datagrams in and hands datagrams out, and
its owner moves them over whatever sockets it has. `RTCTransport` is a ready-made owner
built on Network.framework, for every platform except watchOS.

## What it does

| Area | Support |
| --- | --- |
| ICE | Full ICE and ICE-lite peers, regular nomination, role conflicts, consent checks and expiry, up to 32 numeric IPv4/IPv6 routes, peer relay candidates. Optional host candidates gathered before the offer (`RTCTransport`). |
| DTLS | DTLS 1.2 as client or server, SHA-256 fingerprint pinning, ECDHE with P-256 or P-384, ECDSA or RSA peer certificates, extended master secret, AES-128-GCM. |
| SRTP | AES-128-GCM and AES-256-GCM (RFC 7714), replay protection, NACK repair caches. |
| Audio | One Opus stream each way: in-band FEC, DTX, RFC 2198 RED, NACK, RFC 4733 telephone events. An adaptive jitter buffer that reports losses in their playout slot (with the next packet, for FEC), or pass-through delivery for an app's own jitter buffer. |
| Video | H.264 (packetization mode 1) in Constrained Baseline or High: camera and screen share sending, up to 16 incoming cameras and one presentation with NACK, PLI and RTX, RTCP sender and receiver reports. |
| Data | One reliable, ordered SCTP data channel for text or binary messages, up to the peer's `max-message-size` (at most 64 KiB). |
| Calls | Offers and answers, direction updates (hold and resume, adding a camera or presentation), moving a running call to a new socket. |
| Diagnostics | Value-free packet traces and counters, media health, the receive jitter timeline and an optional summary of the peer's receiver reports. |

Not supported: renegotiation beyond direction updates, ICE restart, TURN allocation,
TCP, simulcast, congestion control feedback (TWCC, REMB), adaptive bitrate and codecs
other than Opus and H.264. The engine does not encode or decode media: use
VideoToolbox for H.264 (`H264SampleBufferBridge` converts sample buffers) and libopus
or AudioToolbox for Opus.

## Installation

```swift
dependencies: [
    .package(url: "https://github.com/felixbuenemann/SwiftRTC.git", from: "0.1.0")
],
targets: [
    .target(name: "MyApp", dependencies: ["SwiftRTC"])
]
```

Requires Swift 6 and iOS 18, watchOS 11, macOS 15, tvOS 18 or visionOS 2.

## Usage

### With RTCTransport

```swift
import SwiftRTC

let transport = try RTCTransport(configuration: .init(videoEnabled: false, name: "MyApp"))
let offer = try await transport.makeOffer()
let answer = try await signaling.exchange(offer)   // your signaling
try await transport.applyAnswer(answer)

Task {
    for await event in transport.events {
        switch event {
        case .rtc(.channelReady): try await transport.sendText(Data(#"{"hello":1}"#.utf8))
        case .rtc(.text(let message)): handle(message)
        case .rtc(.opus(let packet, let timestamp)): decode(packet, timestamp)
        case .rtc(.opusLost(_, let samples, let next)): conceal(samples, fec: next)
        case .failed(let reason): print(reason)
        default: break
        }
    }
}
// 20 ms Opus packets; timestamps count 48 kHz samples.
try await transport.sendOpus(packet, timestamp: samplesSent)
```

### With your own sockets

`RTCSession` is not thread-safe: call it from one serial queue. After every call, send
the datagrams from `takeEvents()`, and call `tick(now:)` again at `nextDeadline`. `now`
is a monotonic clock in milliseconds.

```swift
let session = try RTCSession(configuration: .init(videoEnabled: false, name: "MyApp"))
let offer = try session.makeOffer()
for (id, candidate) in try session.applyAnswer(answer).enumerated() {
    // Open a UDP socket to candidate.host:candidate.port, then register it.
    try session.addRoute(id: id, remoteAddress: numericAddress, port: candidate.port, now: now())
}
// Datagram from route `id`:
try session.receive(datagram, route: id, now: now())
for event in session.takeEvents() {
    switch event {
    case .datagram(let route, let bytes): sockets[route]?.send(bytes)
    case .connected: break                          // DTLS and SRTP are up
    case .text(let message): handle(message)
    default: break
    }
}
```

### Configuration

`RTCSession.Configuration` sets what the offer contains and how media is handled. The
most useful options:

| Option | Default | Meaning |
| --- | --- | --- |
| `videoEnabled` | `true` | Offer a camera section. |
| `name` | `"SwiftRTC"` | Written into the SDP, the RTCP CNAME and the DTLS certificate. |
| `dataChannelEnabled`, `channelLabel` | `true`, `"events"` | The data channel and its label; some peers expect a particular label. |
| `h264Profile`, `h264Level` | `.baseline`, nil | The H.264 profile offered. With a level (such as `0x33` for 5.1) the offer names that level and accepts answers up to it. |
| `receiveCamera` | `true` | `false` offers the camera send-only. |
| `offerOpusRED`, `offerTelephoneEvents` | `true` | Leave these formats out for peers that want a small offer. |
| `audioNACK` | `true` | Repair lost audio by retransmission. Turn it off when the jitter buffer is shorter than a round trip, so resends arrive too late. |
| `audioPassThrough` | `false` | Hand every Opus packet on as it arrives (`.opusPacket`), for an app's own jitter buffer. |
| `summarizesPeerFeedback` | `false` | Emit `.peerFeedback` lines on the peer's receiver reports, NACKs and PLIs. |
| `additionalReceiveVideoSections`, `receiveOnlySharingVideo`, `receiveVideoRTX` | none | Meeting layouts: extra camera sections, a presentation section, RTX. |

## Testing

```sh
swift test
```

The interoperability tests run against `Tools/InteropPeer`, a local peer built on the
Rust [str0m](https://github.com/algesten/str0m) library. It listens only on 127.0.0.1
and needs no account or service:

```sh
cargo build --release --locked --manifest-path Tools/InteropPeer/Cargo.toml
Tools/run-interop-tests.sh
```

The script starts the peer and runs the suite once for each switch: `SWIFTRTC_INTEROP`
(ICE, DTLS, AES-256 SRTP, Opus, H.264, NACK, PLI, fragmented SCTP),
`SWIFTRTC_NETWORK_INTEROP`, `SWIFTRTC_VIDEO_RR`, `SWIFTRTC_RTP_ONLY`,
`SWIFTRTC_DTLS_SERVER_INTEROP` and `SWIFTRTC_HOST_CANDIDATES`. Set `SWIFTRTC_PEER_PORT`
when 18775 and 18776 are taken. `SWIFTRTC_BENCH=1` runs the SRTP benchmarks.

## Origin

The engine began in a watchOS voice app and grew in a calling app for macOS and iOS,
where it gained full ICE, the DTLS server role, multiparty video and the
Network.framework transport. Both apps now use this package.

## License

MIT, see [LICENSE](LICENSE). The test peer's dependencies have their own licenses
(`Tools/InteropPeer/Cargo.lock`); none of them is part of the library.
