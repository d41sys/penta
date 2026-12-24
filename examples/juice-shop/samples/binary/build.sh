#!/bin/sh
# Builds every binary sample into OUT_DIR. Run as root inside alpine:3.23.
set -eu

[ $# -eq 1 ] || { echo "usage: build.sh OUT_DIR" >&2; exit 2; }
src=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$1"
out=$(cd "$1" && pwd)

apk add --no-cache zig clang21 compiler-rt llvm21 openjdk17-jdk python3 squashfs-tools openssl

R8_VERSION=8.13.19
R8_SHA256=7712edbae6a71f35937ffc1bd5f4c202919ef2a5e58d3c3544015a868a3cf457

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export ZIG_GLOBAL_CACHE_DIR="$work/zig" ZIG_LOCAL_CACHE_DIR="$work/zig"
mkdir -p "$out/afl/seeds" "$out/captures" "$out/crash" "$out/rules"

# Native programs. The flags remove the mitigations on purpose.
cc() {
    zig cc -O0 -g0 -w -fno-sanitize=undefined -fno-stack-protector -fno-pie "$@"
}
for arch in x86_64 aarch64; do
    cc -target "$arch-linux-musl" -static -no-pie "$src/src/vulnparser.c" -o "$out/vulnparser-$arch"
    cc -target "$arch-linux-musl" -static -no-pie "$src/src/afl_target.c" -o "$out/afl/afl_target-$arch"
done
cc -target x86_64-windows-gnu "$src/src/vulnparser.c" -o "$out/vulnparser.exe"
cc -target aarch64-macos "$src/src/vulnparser.c" -o "$out/vulnparser-macho"
zig cc -target wasm32-freestanding -nostdlib -fno-builtin -O1 -g0 -s -Wl,--no-entry \
    "$src/src/wasm_module.c" -o "$out/module.wasm"
rm -f "$out"/*.pdb "$out"/*.lib "$out"/afl/*.pdb
# Keep the symbols for the decompilers, drop the C library debug info.
for f in "$out"/vulnparser-x86_64 "$out"/vulnparser-aarch64 "$out"/afl/afl_target-*; do
    /usr/lib/llvm21/bin/llvm-strip --strip-debug "$f"
done
cp "$src/src/vulnparser.c" "$out/"
cp "$src/src/afl_target.c" "$out/afl/"
cp "$src"/seeds/* "$out/afl/seeds/"

# A real ASan report from the same source.
clang-21 -g -O0 -fno-omit-frame-pointer -fsanitize=address "$src/src/vulnparser.c" -o "$work/vulnparser-asan"
printf 'NAME %064d\n' 0 >"$work/overflow.txt"
ASAN_OPTIONS=detect_leaks=0 ASAN_SYMBOLIZER_PATH=/usr/lib/llvm21/bin/llvm-symbolizer \
    "$work/vulnparser-asan" "$work/overflow.txt" >/dev/null 2>"$out/crash/asan.txt" || true
grep -q 'AddressSanitizer: stack-buffer-overflow' "$out/crash/asan.txt"

# Android APK: stubs stand in for android.jar and are left out of the DEX.
wget -q -O "$work/r8.jar" "https://dl.google.com/dl/android/maven2/com/android/tools/r8/$R8_VERSION/r8-$R8_VERSION.jar"
echo "$R8_SHA256  $work/r8.jar" | sha256sum -c -
jdk=/usr/lib/jvm/java-17-openjdk/bin
"$jdk/javac" --release 8 -nowarn -d "$work/stubs" $(find "$src/apk/stubs" -name '*.java')
"$jdk/javac" --release 8 -nowarn -cp "$work/stubs" -d "$work/classes" $(find "$src/apk/java" -name '*.java')
mkdir "$work/dex"
"$jdk/java" -cp "$work/r8.jar" com.android.tools.r8.D8 --release --min-api 23 \
    --classpath "$work/stubs" --output "$work/dex" $(find "$work/classes" -name '*.class')
cp "$work/dex/classes.dex" "$out/classes.dex"
python3 "$src/apk/pack.py" "$src/apk/AndroidManifest.xml" "$out/classes.dex" "$out/lab.apk" "$out/AndroidManifest.axml"

# Firmware: the key and password hash are made here, so none is committed.
root="$work/rootfs"
cp -R "$src/rootfs" "$root"
mkdir -p "$root/etc/dropbear" "$root/usr/bin"
printf 'root:%s:19000:0:99999:7:::\nadmin:%s:19000:0:99999:7:::\n' \
    "$(openssl passwd -1 -salt labsalt1 password)" \
    "$(openssl passwd -1 -salt labsalt2 admin)" >"$root/etc/shadow"
openssl genrsa -traditional -out "$root/etc/dropbear/lab_rsa_key.pem" 2048 2>/dev/null
chmod 644 "$root/etc/passwd" "$root/etc/shadow" "$root/etc/dropbear/lab_rsa_key.pem"
cp "$out/vulnparser-aarch64" "$root/usr/bin/vulnparser"
chmod 4755 "$root/usr/bin/vulnparser"
mksquashfs "$root" "$work/root.squashfs" -all-root -noappend -no-progress -quiet -comp gzip
python3 "$src/firmware.py" "$work/root.squashfs" "$out/firmware.bin"

# Captures and rules.
python3 "$src/captures/captures.py" "$out/captures"
cp "$src/captures/can.log" "$src/captures/ble_gatt.txt" "$out/captures/"
cp "$src/rules/lab.rules" "$src/rules/lab.yar" "$out/rules/"

cp "$src/index.json" "$out/index.json"
chmod -R a+rX "$out"
