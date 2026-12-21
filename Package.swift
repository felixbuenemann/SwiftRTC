// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "SwiftRTC",
    platforms: [.iOS(.v18), .watchOS(.v11), .macOS(.v15), .tvOS(.v18), .visionOS(.v2)],
    products: [
        .library(name: "SwiftRTC", targets: ["SwiftRTC"]),
    ],
    targets: [
        .target(name: "SwiftRTC"),
        .testTarget(name: "SwiftRTCTests", dependencies: ["SwiftRTC"]),
    ],
    swiftLanguageModes: [.v6]
)
