import Foundation

/// Explicitly negotiated H.264 format; High is an opt-in hardware path.
public enum H264Profile: String, Sendable, Codable { case baseline, high }
