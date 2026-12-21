/// An on-demand sample of the counters used by RTP/RTCP and the ICE route.
/// Time is monotonic. The sender totals exclude RTP headers and retransmissions.
package struct RTCMediaHealth: Sendable {
    package struct Sender: Sendable {
        package let packets: UInt32
        package let octets: UInt32
        package let frames: UInt64
    }

    package struct Reception: Sendable {
        package let expected: UInt64
        package let received: UInt64
        package let jitterMilliseconds: Double?

        package init(expected: UInt64, received: UInt64, jitterMilliseconds: Double?) {
            self.expected = expected
            self.received = received
            self.jitterMilliseconds = jitterMilliseconds
        }

        package func interval(since previous: Self) -> (expected: UInt64, lost: UInt64)? {
            guard expected > previous.expected, received >= previous.received else { return nil }
            let expected = self.expected - previous.expected
            let received = self.received - previous.received
            return (expected, expected - min(expected, received))
        }
    }

    package struct VideoReceiver: Sendable {
        package let ssrc: UInt32
        package let mid: String
        package let ordinal: UInt64
        package let generation: UInt64
        package let payloadBytes: UInt64
        package let frames: UInt64
        package let reception: Reception

        package func matchesSource(_ previous: Self) -> Bool {
            ordinal == previous.ordinal && generation == previous.generation && ssrc == previous.ssrc && mid == previous.mid
        }
    }

    package let milliseconds: UInt64
    package let roundTripMilliseconds: UInt64?
    package let audioSent: Sender
    package let audioReceived: Reception
    package let cameraSent: Sender
    package let screenSent: Sender?
    package let videoReceived: [VideoReceiver]
}
