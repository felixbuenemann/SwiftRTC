/// Shared resource limits for remote camera streams and one independent presentation.
public enum RTCVideoReceiveCapacity {
    public static let cameras = 16
    public static let withPresentation = cameras + 1
    static let maximumAuthenticatedSources = 2 * withPresentation + 2

    public static func acceptsNewSource(count: Int, hasPresentation: @autoclosure () -> Bool) -> Bool {
        count < cameras || (count == cameras && hasPresentation())
    }
}
