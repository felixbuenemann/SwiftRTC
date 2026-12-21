// Ported from the user-owned WatchGPT SwiftRTC stack (5c0d1044f9a6).
// Teamz changes and provenance are documented in docs/rtc.md.
import Foundation
import Network

/// ICE identifies a UDP route by numeric IP and port. Network.framework may
/// associate that same address with an interface, which changes NWEndpoint ==.
/// Scoped link-local addresses need a zone ID the native ABI cannot represent.
struct RTCUDPAddress: Hashable, Sendable {
    let bytes: Data
    let port: UInt16

    init?(_ endpoint: NWEndpoint?) {
        guard case .hostPort(let host, let port) = endpoint, port.rawValue != 0 else { return nil }
        switch host {
        case .ipv4(let address):
            guard !address.isLinkLocal else { return nil }
            bytes = address.rawValue
        case .ipv6(let address):
            guard !address.isLinkLocal else { return nil }
            bytes = address.rawValue
        default: return nil
        }
        self.port = port.rawValue
    }

    var endpoint: NWEndpoint {
        let host: NWEndpoint.Host = bytes.count == 4
            ? .ipv4(IPv4Address(bytes)!) : .ipv6(IPv6Address(bytes)!)
        return .hostPort(host: host, port: NWEndpoint.Port(rawValue: port)!)
    }

    static func matches(_ first: NWEndpoint?, _ second: NWEndpoint?) -> Bool {
        guard let first = Self(first), let second = Self(second) else { return false }
        return first == second
    }

}
