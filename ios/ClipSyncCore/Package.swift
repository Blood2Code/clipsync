// swift-tools-version:5.9
import PackageDescription

let package = Package(
    name: "ClipSyncCore",
    platforms: [.iOS(.v16), .macOS(.v13)],
    products: [.library(name: "ClipSyncCore", targets: ["ClipSyncCore"])],
    dependencies: [
        // Argon2id is not in CryptoKit. Only Argon.swift uses this package.
        .package(url: "https://github.com/tmthecoder/Argon2Swift.git", from: "1.0.0"),
    ],
    targets: [
        .target(name: "ClipSyncCore", dependencies: [.product(name: "Argon2Swift", package: "Argon2Swift")]),
        .testTarget(name: "ClipSyncCoreTests", dependencies: ["ClipSyncCore"], resources: [.copy("vectors")]),
    ]
)
