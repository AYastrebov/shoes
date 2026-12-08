// swift-tools-version: 6.0

// KVN: SwiftPM wants this file at the root of the repository. The rest is in kvn/.
import Foundation
import PackageDescription

// The release workflow sets these in the commit that it tags. On the branch there is no release,
// so build the framework with kvn/scripts/build-apple.sh and set SHOES_LOCAL_XCFRAMEWORK.
let shoesRelease = "v0.10.2"
let shoesChecksum = "117660b6f9ecc6eddc2b6a6072c011bdb3b660b15b1f23db0789823d6ad18e8f"

let shoesFFI: Target =
    ProcessInfo.processInfo.environment["SHOES_LOCAL_XCFRAMEWORK"] != nil
    ? .binaryTarget(name: "ShoesFFI", path: "kvn/output/apple/Shoes.xcframework")
    : .binaryTarget(
        name: "ShoesFFI",
        url: "https://github.com/AYastrebov/shoes/releases/download/\(shoesRelease)/Shoes.xcframework.zip",
        checksum: shoesChecksum)

let package = Package(
    name: "ShoesTunnel",
    platforms: [.iOS(.v18)],
    products: [
        // For the extension.
        .library(name: "ShoesTunnel", targets: ["ShoesTunnel"]),
        // For the app, which it keeps free of the engine.
        .library(name: "ShoesTunnelHost", targets: ["ShoesTunnelHost"]),
    ],
    targets: [
        shoesFFI,
        // What the two exchange.
        .target(
            name: "ShoesTunnelCore",
            path: "kvn/swift/Sources/ShoesTunnelCore"),
        .target(
            name: "ShoesTunnelHost",
            dependencies: ["ShoesTunnelCore"],
            path: "kvn/swift/Sources/ShoesTunnelHost",
            linkerSettings: [.linkedFramework("NetworkExtension")]),
        .target(
            name: "ShoesTunnel",
            dependencies: ["ShoesTunnelCore", "ShoesFFI"],
            path: "kvn/swift/Sources/ShoesTunnel",
            linkerSettings: [.linkedFramework("NetworkExtension")]),
        .testTarget(
            name: "ShoesTunnelCoreTests",
            dependencies: ["ShoesTunnelCore"],
            path: "kvn/swift/Tests/ShoesTunnelCoreTests"),
        .testTarget(
            name: "ShoesTunnelTests",
            dependencies: ["ShoesTunnel"],
            path: "kvn/swift/Tests/ShoesTunnelTests"),
    ],
    swiftLanguageModes: [.v6]
)
