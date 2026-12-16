// swift-tools-version: 6.0

import Foundation
import PackageDescription

let release = "https://github.com/Crdzbird/cb2/releases/download/v0.5.0/Cb2C.xcframework.zip"
let checksum = "887efbda470a92cdace6a21ce39b475a0cdf0cba07447acfd7b3a34649407842"

let local = "bindings/swift/Cb2C.xcframework"
let engine: Target =
    FileManager.default.fileExists(atPath: "\(Context.packageDirectory)/\(local)")
    ? .binaryTarget(name: "CCb2", path: local)
    : .binaryTarget(name: "CCb2", url: release, checksum: checksum)

let package = Package(
    name: "cb2",
    platforms: [.macOS(.v13), .iOS(.v16), .watchOS(.v10)],
    products: [
        .library(name: "Cb2", targets: ["Cb2"])
    ],
    targets: [
        engine,
        .target(name: "Cb2", dependencies: ["CCb2"], path: "bindings/swift/Sources/Cb2"),
    ]
)
