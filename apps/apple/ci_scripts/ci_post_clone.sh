#!/bin/bash
set -euo pipefail

if [[ ${CI_XCODE_CLOUD:-} != TRUE && ${GITHUB_ACTIONS:-} != true ]]; then
    echo 'Apple builds run only in Xcode Cloud or GitHub Actions.' >&2
    exit 1
fi

# Test runners receive the first phase's products, not another source checkout.
case "$CI_XCODEBUILD_ACTION" in
    test-without-building) exit 0 ;;
    build|build-for-testing|analyze) ;;
    *) echo "Unsupported Apple verification action: $CI_XCODEBUILD_ACTION" >&2; exit 1 ;;
esac

case "$CI_PRODUCT_PLATFORM:$CI_XCODE_SCHEME" in
    iOS:ClashNext-iOS)
        # For a Build action choose Any iOS Device. If configured for Any iOS
        # Simulator instead, set CN_IOS_BUILD_SDK=iphonesimulator in the workflow.
        sdk=${CN_IOS_BUILD_SDK:-iphoneos}
        if [[ $CI_XCODEBUILD_ACTION == build-for-testing ]]; then sdk=iphonesimulator; fi
        case "$sdk" in
            iphoneos|iphonesimulator) ;;
            *) echo "Invalid iOS SDK: $sdk" >&2; exit 1 ;;
        esac ;;
    macOS:ClashNext-macOS) sdk=macosx ;;
    *) echo "Unsupported Apple platform/scheme: $CI_PRODUCT_PLATFORM/$CI_XCODE_SCHEME" >&2; exit 1 ;;
esac

export IPHONEOS_DEPLOYMENT_TARGET=17.0 MACOSX_DEPLOYMENT_TARGET=14.0
case "$sdk" in
    iphoneos)
        target=aarch64-apple-ios
        clang_target=arm64-apple-ios${IPHONEOS_DEPLOYMENT_TARGET} ;;
    iphonesimulator)
        target=aarch64-apple-ios-sim
        clang_target=arm64-apple-ios${IPHONEOS_DEPLOYMENT_TARGET}-simulator ;;
    macosx)
        target=aarch64-apple-darwin
        clang_target=arm64-apple-macos${MACOSX_DEPLOYMENT_TARGET} ;;
esac

cd "$(dirname "$0")/../../.."
command -v xcodegen >/dev/null || brew install xcodegen
xcodegen generate --spec apps/apple/project-cloud.yml

if ! command -v rustup >/dev/null; then
    brew install rustup
    export PATH="$(brew --prefix rustup)/bin:$PATH"
    rustup toolchain install stable --profile minimal --no-self-update
fi
rustup target add --toolchain stable "$target"

# Scope bindgen to the target so host build scripts keep their own SDK.
sysroot=$(xcrun --sdk "$sdk" --show-sdk-path)
export "BINDGEN_EXTRA_CLANG_ARGS_${target//-/_}=--target=$clang_target -isysroot \"$sysroot\""
export CARGO_TARGET_DIR="$PWD/target"
packages=(-p cn-ffi)
if [[ ${GITHUB_ACTIONS:-} == true ]]; then
    # Preserve the broader Rust coverage of the existing Apple matrix in one build.
    [[ $target == "$APPLE_TARGET" ]] || { echo "Expected $APPLE_TARGET, got $target" >&2; exit 1; }
    packages=(--workspace)
fi
echo "Preparing cn-ffi/native_scripts for $CI_XCODEBUILD_ACTION ($sdk, $target)"
cargo +stable build "${packages[@]}" --features cn-ffi/native_scripts --target "$target"
