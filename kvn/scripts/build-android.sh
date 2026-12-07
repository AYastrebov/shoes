#!/usr/bin/env bash
# Builds kvn/output/shoes-release.aar.
#
# Needs the Android SDK (ANDROID_HOME) and NDK (ANDROID_NDK_HOME, or the newest in the SDK),
# cargo-ndk, Java 17+, and Gradle 9.6+ as GRADLE or in the PATH.
source "$(dirname "$0")/common.sh"

if [ -z "${ANDROID_HOME:-}" ]; then
    export ANDROID_HOME=$HOME/Library/Android/sdk
fi
if [ -z "${ANDROID_NDK_HOME:-}" ]; then
    ANDROID_NDK_HOME=$(find "$ANDROID_HOME/ndk" -mindepth 1 -maxdepth 1 | sort -V | tail -1)
    export ANDROID_NDK_HOME
fi
gradle=${GRADLE:-gradle}
for tool in cargo-ndk "$gradle"; do
    command -v "$tool" > /dev/null || fail "$tool is not installed"
done

need_targets aarch64-linux-android armv7-linux-androideabi x86_64-linux-android

libraries=kvn/android/src/main/jniLibs
rm -rf "$libraries"
cargo ndk -t arm64-v8a -t armeabi-v7a -t x86_64 -P 21 -o "$libraries" -- \
    build --release --lib --locked
# cargo-ndk also copies those of dependencies, which are linked into ours.
find "$libraries" -name '*.so' ! -name libshoes.so -delete

# The compiler checks neither half of JNI against the other. This notices a function that upstream
# renamed.
kotlin=kvn/android/src/main/java/com/shoesproxy/ShoesNative.kt
nm=$(find "$ANDROID_NDK_HOME/toolchains" -name llvm-nm | head -1)
for library in "$libraries"/*/libshoes.so; do
    exported=$("$nm" -D --defined-only "$library")
    for function in $(sed -n 's/.*external fun \([A-Za-z]*\)(.*/\1/p' "$kotlin"); do
        grep -q " Java_com_shoesproxy_ShoesNative_$function\$" <<< "$exported" ||
            fail "$library does not export $function"
    done
done
if grep -Eq 'external fun (start|stop)\(' "$kotlin"; then
    fail "ShoesNative.start and stop would call upstream's, which take other arguments"
fi

"$gradle" -p kvn/android --no-daemon assembleRelease
mkdir -p "$output"
cp kvn/android/build/outputs/aar/*-release.aar "$output/shoes-release.aar"
ls -l "$output/shoes-release.aar"
