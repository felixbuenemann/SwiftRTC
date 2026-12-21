import Foundation

/// Signaling address of Tools/InteropPeer. SWIFTRTC_PEER_PORT moves it off the default
/// 18775 (the peer then uses the next port for UDP).
let interopPeerURL: URL = {
    let port = ProcessInfo.processInfo.environment["SWIFTRTC_PEER_PORT"].flatMap { UInt16($0) } ?? 18775
    return URL(string: "http://127.0.0.1:\(port)/session")!
}()
