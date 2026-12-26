// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "Fenc",
    platforms: [
        .iOS(.v15),
        .macOS(.v12),
    ],
    products: [
        .library(name: "Fenc", targets: ["Fenc"]),
    ],
    targets: [
        .systemLibrary(
            name: "Cfenc",
            path: "Sources/Cfenc"
        ),
        .target(
            name: "Fenc",
            dependencies: ["Cfenc"],
            path: "Sources/Fenc"
        ),
    ]
)
