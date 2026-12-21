import Network
import Testing
@testable import SwiftRTC

@Test func interfaceMetadataDoesNotChangeIPv4OrIPv6RouteIdentity() throws {
    let ipv6 = try #require(IPv6Address("2001:db8::1%lo0"))
    let interface = try #require(ipv6.interface)
    let ipv4 = try #require(IPv4Address(IPv4Address("192.0.2.1")!.rawValue, interface))
    let cases: [(NWEndpoint, NWEndpoint)] = [
        (.hostPort(host: .ipv4(ipv4), port: 443), .hostPort(host: "192.0.2.1", port: 443)),
        (.hostPort(host: .ipv6(ipv6), port: 443), .hostPort(host: "2001:db8::1", port: 443))
    ]
    for (scoped, plain) in cases {
        // This was the false rejection on the transport's ready path.
        #expect(scoped != plain)
        #expect(RTCUDPAddress.matches(scoped, plain))
        #expect(try #require(RTCUDPAddress(scoped)).endpoint == plain)
        #expect(Set([RTCUDPAddress(scoped), RTCUDPAddress(plain)]).count == 1)
    }
}

@Test func numericRouteIdentityStillRejectsIPPortAndFamilyChanges() {
    let expected: NWEndpoint = .hostPort(host: "192.0.2.1", port: 443)
    let others: [NWEndpoint] = [
        .hostPort(host: "192.0.2.2", port: 443),
        .hostPort(host: "192.0.2.1", port: 444),
        .hostPort(host: "2001:db8::1", port: 443),
        .hostPort(host: .ipv6(IPv6Address("::ffff:192.0.2.1")!), port: 443),
        .hostPort(host: "voice.example", port: 443)
    ]
    for other in others { #expect(!RTCUDPAddress.matches(expected, other)) }
    #expect(!RTCUDPAddress.matches(nil, expected))
    #expect(!RTCUDPAddress.matches(nil, nil))
}

@Test func unsupportedScopedRoutesNeverCompareAsValidRoutes() {
    let endpoints: [NWEndpoint] = [
        .hostPort(host: "fe80::1%lo0", port: 443),
        .hostPort(host: "169.254.1.1", port: 443),
        .hostPort(host: "192.0.2.1", port: .any),
        .hostPort(host: "voice.example", port: 443)
    ]
    for endpoint in endpoints {
        #expect(RTCUDPAddress(endpoint) == nil)
        #expect(!RTCUDPAddress.matches(endpoint, endpoint))
    }
}
