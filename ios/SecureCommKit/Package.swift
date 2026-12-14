// swift-tools-version:5.9
import PackageDescription

let package = Package(
    name: "SecureCommKit",
    platforms: [.iOS(.v16), .macOS(.v13)],
    products: [
        .library(name: "SecureCommCrypto", targets: ["SecureCommCrypto"]),
    ],
    targets: [
        .target(name: "SecureCommCrypto"),
        .testTarget(
            name: "SecureCommCryptoTests",
            dependencies: ["SecureCommCrypto"],
            resources: [.process("CryptoVectors.json")]
        ),
    ]
)
