# iOS / Swift Bindings (`bindings/ios/`)

Thin SwiftPM wrapper over the pure C11 ABI (`include/fenc/fenc.h`).

## Building `fenc.xcframework` on macOS
```bash
# 1. Device (ios-arm64)
cmake -B build-ios-arm64 -G Xcode \
  -DCMAKE_SYSTEM_NAME=iOS \
  -DCMAKE_OSX_ARCHITECTURES=arm64 \
  -DCMAKE_OSX_DEPLOYMENT_TARGET=15.0 \
  -DFENC_WITH_SODIUM=ON \
  -DFENC_SODIUM_ROOT=/path/to/libsodium-ios-arm64 \
  -DFENC_BUILD_C_API=ON \
  -DFENC_BUILD_TESTS=OFF
cmake --build build-ios-arm64 --config Release

# 2. Simulator (ios-arm64)
cmake -B build-ios-sim -G Xcode \
  -DCMAKE_SYSTEM_NAME=iOS \
  -DCMAKE_OSX_SYSROOT=iphonesimulator \
  -DCMAKE_OSX_ARCHITECTURES=arm64 \
  -DCMAKE_OSX_DEPLOYMENT_TARGET=15.0 \
  -DFENC_WITH_SODIUM=ON \
  -DFENC_SODIUM_ROOT=/path/to/libsodium-ios-sim \
  -DFENC_BUILD_C_API=ON \
  -DFENC_BUILD_TESTS=OFF
cmake --build build-ios-sim --config Release

# 3. Combine into XCFramework
xcodebuild -create-xcframework \
  -library build-ios-arm64/Release-iphoneos/libfenc_c_api.a -headers include \
  -library build-ios-sim/Release-iphonesimulator/libfenc_c_api.a -headers include \
  -output build/fenc.xcframework
```

## Swift Usage
```swift
import Fenc

let ctx = try FencContext()
let key = Data(repeating: 0x42, count: 32)
let ct = try ctx.encrypt(plaintext: Data("hello".utf8), key: key)
let pt = try ctx.decrypt(ciphertext: ct, key: key)
```
