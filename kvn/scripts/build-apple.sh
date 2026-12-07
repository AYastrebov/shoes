#!/usr/bin/env bash
# Builds kvn/output/apple/Shoes.xcframework, for iOS devices and the simulator on Apple silicon.
#
# Needs Xcode and cbindgen. With "test", also tests the Swift package on a simulator.
source "$(dirname "$0")/common.sh"

command -v cbindgen > /dev/null || fail "cbindgen is not installed"
# As in Package.swift.
export IPHONEOS_DEPLOYMENT_TARGET=18.0
targets=(aarch64-apple-ios aarch64-apple-ios-sim)
need_targets "${targets[@]}"

apple=$output/apple
rm -rf "$apple"
mkdir -p "$apple/include"
libraries=()
for target in "${targets[@]}"; do
    cargo build --release --lib --locked --target "$target"
    mkdir "$apple/$target"
    # Two thirds of it is LLVM bitcode, which strip removes. Only from the Rust objects, as it breaks
    # the unwind information of some of AWS-LC's.
    objects=$(mktemp -d)
    (
        cd "$objects"
        ar x "$root/target/$target/release/libshoes.a"
        strip -S -x ./*.rcgu.o
        find . -name '*.o' | libtool -static -no_warning_for_no_symbols \
            -filelist /dev/stdin -o "$apple/$target/libshoes.a"
    )
    rm -r "$objects"
    libraries+=(-library "$apple/$target/libshoes.a" -headers "$apple/include")
done

# Not upstream's copy in include/, which lacks our functions. After the builds, as it may update
# Cargo.lock.
cbindgen --quiet --config cbindgen.toml --output "$apple/include/shoes.h"
cp kvn/swift/module.modulemap "$apple/include/"

xcodebuild -create-xcframework "${libraries[@]}" -output "$apple/Shoes.xcframework"
(cd "$apple" && zip -qry Shoes.xcframework.zip Shoes.xcframework)
ls -l "$apple/Shoes.xcframework.zip"

if [ "${1:-}" = test ]; then
    device=$(xcrun simctl list devices available -j |
        python3 -c 'import json, sys
print([device["udid"]
       for runtime, devices in json.load(sys.stdin)["devices"].items() if ".iOS-" in runtime
       for device in devices if device["name"].startswith("iPhone")][-1])')
    SHOES_LOCAL_XCFRAMEWORK=1 xcodebuild test -quiet -scheme ShoesTunnel-Package \
        -destination "id=$device" -derivedDataPath "$output/derived"
fi
