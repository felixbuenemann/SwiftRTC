/// An on-demand sample of the counters used by RTP/RTCP and the ICE route.
/// Time is monotonic. The sender totals exclude RTP headers and retransmissions.
public struct RTCMediaHealth: Sendable {
    public struct Sender: Sendable {
        public let packets: UInt32
        public let octets: UInt32
        public let frames: UInt64
    }

    public struct Reception: Sendable {
        public let expected: UInt64
        public let received: UInt64
        public let jitterMilliseconds: Double?

        public init(expected: UInt64, received: UInt64, jitterMilliseconds: Double?) {
            self.expected = expected
            self.received = received
            self.jitterMilliseconds = jitterMilliseconds
        }

        public func interval(since previous: Self) -> (expected: UInt64, lost: UInt64)? {
            guard expected > previous.expected, received >= previous.received else { return nil }
            let expected = self.expected - previous.expected
            let received = self.received - previous.received
            return (expected, expected - min(expected, received))
        }
    }

    public struct VideoReceiver: Sendable {
        public let ssrc: UInt32
        public let mid: String
        public let ordinal: UInt64
        public let generation: UInt64
        public let payloadBytes: UInt64
        public let frames: UInt64
        public let reception: Reception

        public func matchesSource(_ previous: Self) -> Bool {
            ordinal == previous.ordinal && generation == previous.generation && ssrc == previous.ssrc && mid == previous.mid
        }
    }

    public let milliseconds: UInt64
    public let roundTripMilliseconds: UInt64?
    public let audioSent: Sender
    public let audioReceived: Reception
    public let cameraSent: Sender
    public let screenSent: Sender?
    public let videoReceived: [VideoReceiver]
}
