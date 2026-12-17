#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
[[ $(uname -sm) == 'Linux x86_64' ]] || { echo "Build on papa (x86_64 Linux)" >&2; exit 1; }
bt=$PWD/.tools/build-tools_r35_linux/android-15
jar=$PWD/.tools/platform-35_r02/android-35/android.jar
bin=$PWD/.tools/android-ndk-r27c-linux/android-ndk-r27c/toolchains/llvm/prebuilt/linux-x86_64/bin
if [[ ! -x $bin/clang || ! -f $jar || ! -x $bt/aapt2 ]]; then python3 prepare.py; fi
if [[ -f /etc/NIXOS ]]; then
    loader=$(patchelf --print-interpreter "$(command -v bash)")
    for file in "$bt/aapt2" "$bin/clang-18" "$bin/lld"; do
        if [[ $(patchelf --print-interpreter "$file") != "$loader" ]]; then
            patchelf --set-interpreter "$loader" "$file"
        fi
    done
    export LD_LIBRARY_PATH="$(pkg-config --variable=libdir zlib):${LD_LIBRARY_PATH:-}"
fi
mkdir -p out/{classes,lib/arm64-v8a,home}
export HOME=$PWD/out/home TMPDIR=$PWD/out
export JAVA_TOOL_OPTIONS="-Duser.home=$HOME -Djava.io.tmpdir=$TMPDIR -XX:-UsePerfData"
cc=("$bin/clang" --target=aarch64-linux-android26 -O2 -std=c11 -Wall -Wextra -Werror -Wl,-z,max-page-size=16384)
"${cc[@]}" -fPIC -shared bridge.c -ldl -o out/lib/arm64-v8a/libwcperf.so
"${cc[@]}" ../vk_microbench.c -ldl -o ../vk_microbench-android
javac --release 8 -classpath "$jar" -d out/classes Bench.java
java -cp "$bt/lib/d8.jar" com.android.tools.r8.D8 --min-api 26 --lib "$jar" --output out out/classes/org/waycompose/perf/*.class
"$bt/aapt2" link -I "$jar" --manifest AndroidManifest.xml -o out/base.apk
python3 - <<'PY'
import zipfile
with zipfile.ZipFile("out/base.apk","a",compression=zipfile.ZIP_DEFLATED) as apk:
    for name in ("classes.dex","lib/arm64-v8a/libwcperf.so"):
        apk.write("out/"+name,name)
PY
if [[ ! -f out/debug.p12 ]]; then
    keytool -genkeypair -keystore out/debug.p12 -alias debug -storepass android -keypass android \
        -keyalg RSA -keysize 2048 -validity 3650 -dname CN=WCPerfBench
fi
signer=(java -jar "$bt/lib/apksigner.jar")
"${signer[@]}" sign --ks out/debug.p12 --ks-pass pass:android --out wc-perf-bench.apk out/base.apk
"${signer[@]}" verify --verbose wc-perf-bench.apk
"$bt/aapt2" dump badging wc-perf-bench.apk | grep -E 'package:|native-code:'
