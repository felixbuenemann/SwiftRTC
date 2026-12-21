/// Shared resource limits for remote camera streams and one independent presentation.
package enum RTCVideoReceiveCapacity {
    package static let cameras = 16
    package static let withPresentation = cameras + 1
    static let maximumAuthenticatedSources = 2 * withPresentation + 2

    package static func acceptsNewSource(count: Int, hasPresentation: @autoclosure () -> Bool) -> Bool {
        count < cameras || (count == cameras && hasPresentation())
    }
}
