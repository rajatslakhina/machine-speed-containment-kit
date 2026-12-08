// swift-tools-version:6.0
import PackageDescription

let package = Package(
    name: "MachineSpeedContainment",
    // Only the platforms CI builds: macOS (swift build / swift test) and iOS (xcodebuild).
    // iOS 18 / macOS 15 is the floor because the manual clock uses `Synchronization.Mutex`.
    platforms: [.iOS(.v18), .macOS(.v15)],
    products: [
        .library(name: "MachineSpeedContainment", targets: ["MachineSpeedContainment"]),
    ],
    targets: [
        .target(name: "MachineSpeedContainment"),
        .testTarget(name: "MachineSpeedContainmentTests", dependencies: ["MachineSpeedContainment"]),
    ]
)
