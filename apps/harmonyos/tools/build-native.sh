#!/usr/bin/env bash
# Run from the repository root with an MSRV-compatible Cargo.lock.
set -euo pipefail
: "${OHOS_NATIVE:?set OHOS_NATIVE to the extracted native SDK directory}"
target=aarch64-unknown-linux-ohos
out="$PWD/target/harmonyos"
tools="$OHOS_NATIVE/llvm/bin"
mkdir -p "$out"
# Native build scripts (including vendored OpenSSL) need a compiler executable
# that targets OHOS even when invoked without flags from Cargo's cc crate.
for cc in clang clang++; do
  cat > "$out/$cc" <<WRAPPER
#!/bin/sh
exec "$tools/$cc" --target=aarch64-linux-ohos --sysroot="$OHOS_NATIVE/sysroot" "\$@"
WRAPPER
  chmod +x "$out/$cc"
done
export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_OHOS_LINKER="$out/clang"
export CC_aarch64_unknown_linux_ohos="$out/clang" CXX_aarch64_unknown_linux_ohos="$out/clang++"
export AR_aarch64_unknown_linux_ohos="$tools/llvm-ar" RANLIB_aarch64_unknown_linux_ohos="$tools/llvm-ranlib"
args=(--locked -p cn-ffi --target "$target" --no-default-features --features store_edition)
cargo +1.82.0 tree "${args[@]}" --edges normal,build --format '{p} {f}' > "$out/features.txt"
if grep -w direct_edition "$out/features.txt"; then exit 1; fi
cargo +1.82.0 build --release "${args[@]}"
cmake -S apps/harmonyos/entry/src/main/cpp -B "$out" -G Ninja \
  -DCMAKE_TOOLCHAIN_FILE="$OHOS_NATIVE/build/cmake/ohos.toolchain.cmake" \
  -DOHOS_ARCH=arm64-v8a -DCMAKE_BUILD_TYPE=Release
cmake --build "$out"
so="$out/libclashnext.so"
readelf -hW "$so" > "$out/elf.txt"
grep -Eq 'Machine: +AArch64$' "$out/elf.txt"
grep -Eq 'Class: +ELF64$' "$out/elf.txt"
grep -Eq 'Type: +DYN ' "$out/elf.txt"
nm -D --defined-only --format=just-symbols "$so" > "$out/exports.txt"
for symbol in RegisterClashNext cn_ca_manage_json cn_module_library_json cn_module_remote_json cn_profile_inspect_json cn_profile_runtime_json cn_profile_settings_json cn_profile_trace_json cn_profile_sample cn_json_free \
    cn_profile_backup cn_preferences_backup cn_preferences_sync_json cn_runtime_open_with_selections cn_runtime_snapshot_json cn_runtime_close cn_tun_set_health_probes \
    cn_tun_history_dir cn_node_list_json cn_sub_artifact_json cn_profile_conversion_json \
    cn_dns_lab_json cn_tun_capture_json cn_tun_network_json cn_tun_measurements_json \
    cn_tun_open_with_protect_and_selections cn_tun_send_packet cn_tun_recv_packet cn_tun_snapshot_json cn_tun_set_request_capture cn_tun_select_group cn_tun_trace_json cn_tun_dns_query_json cn_tun_clear_dns_cache cn_tun_close; do
  grep -Fx "$symbol" "$out/exports.txt"
done
readelf -dW "$so" | grep -F '[libace_napi.z.so]'
