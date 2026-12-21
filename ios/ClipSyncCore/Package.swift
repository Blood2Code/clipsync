// swift-tools-version:5.9
import PackageDescription

let package = Package(
    name: "ClipSyncCore",
    platforms: [.iOS(.v16), .macOS(.v13)],
    products: [.library(name: "ClipSyncCore", targets: ["ClipSyncCore"])],
    targets: [
        // Argon2id is plain Swift (Argon.swift) and hashes 64 MiB: keep it optimised even in Debug builds
        .target(name: "ClipSyncCore", swiftSettings: [.unsafeFlags(["-Ounchecked"], .when(configuration: .debug))]),
        .testTarget(name: "ClipSyncCoreTests", dependencies: ["ClipSyncCore"], resources: [.copy("vectors")]),
    ]
)
