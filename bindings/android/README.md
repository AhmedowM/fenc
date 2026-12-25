# Android Kotlin / JNI Binding

Thin Kotlin + C11 JNI wrapper over `libfenc.so` (shipped in `fenc-<version>-android-<abi>.tar.gz` for `arm64-v8a`, `armeabi-v7a`, `x86`, and `x86_64`).

Point your Gradle `externalNativeBuild` at `bindings/android/CMakeLists.txt` with `-DCMAKE_PREFIX_PATH=<extracted-fenc-android-abi-prefix>`.
