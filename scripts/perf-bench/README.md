# GPU parity tests

Run one test per process. A microbenchmark measures about 2.2 seconds after
warmup. A mark scene requests 3 seconds. Startup, APK installation, shader
compilation and teardown add time. Use Python 3.10+ and a foreground graphical
session. No compilation or external page assets are needed on the test host.

```sh
./run-bench.py --list
./run-bench.py run --target native-mac --test vk-sync-rtt --json-out rtt.json
./run-bench.py run --target hl-linux --test vk-draw-batch --width 1280 --height 720
./run-bench.py run --target hl-firefox --test webgl-frag-alu
./run-bench.py run --target android-apk --test gles-draw-batch
./run-bench.py compare --pair browser-linux --test all --threshold-pct 1.0 --json-out web.json
./run-bench.py compare --pair vk-linux --test vk-compute-bw
```

The other pairs are `vk-android`, `browser-android` and `apk-vulkan`.
`vk-linux --test all` includes the nine mark scenes. Runs emit JSON on stdout
and a summary on stderr. Comparisons save both original rows with `--json-out`.
Timeouts are 30 seconds per side, 45 for browser runs. Override with `--timeout`.
Cleanup has a short independent grace period. A comparison returns nonzero for
outside tolerance, skip, missing tools, invalid measurements or wrong dimensions.

## Metrics and dimensions

The default backing size is 1280×720 physical pixels. Specify `--width W --height H`
on either command. The WebGL drawing buffer, WebGPU presentation texture, GLES
fixed-size surface and Vulkan offscreen color attachment use these pixels.
Compute, transfer and fence tests carry the requested size as metadata only.
No test measures desktop presentation latency.

Delta is 100 × (target − baseline) / baseline. Positive means slower for
latency (µs) and faster for throughput. PASS requires absolute delta ≤ threshold
on the unrounded numbers. A single run cannot establish statistical parity.
Repeat under stable temperatures and compare devices and drivers in the JSON.
Web pages may receive redacted adapter strings and cannot prove Firefox compositor
mode. Check about:support separately for WebRender. A score from llvmpipe,
SwiftShader or a different ICD does not establish hardware parity.

Vulkan samples include the fence wait. Compute reuses recorded commands.
Draw includes command recording. Upload includes host writes plus the GPU copy.
Bandwidth counts read + write for compute and payload only for upload. Browser
throughput uses median synchronized work time excluding requestAnimationFrame
pacing. Browser fps includes pacing. Mark tools supply their own FPS and
FrameTime, which are kept as reported.

## Launch configuration

* **native-mac** uses `vk_microbench-mac`. Select the KosmicKrisp manifest via
  `VK_DRIVER_FILES` or `VK_ICD_FILENAMES` with a discoverable Vulkan loader,
  or set `BENCH_VULKAN_LIB` to an absolute loader or driver dylib.
  The first enumerated device is used. Check device_name and driver_info.
* **hl-linux** reuses the installed darwin-subsystem-linux-firefox mk-app runner and a live
  Wayland session. It supplies sv_icd.json, SV_SOCKET, SV_BELL and the guest
  filesystem. If auto-discovery fails, set `BENCH_HL_EXEC` to a shell-quoted
  argv prefix, e.g. `/nix/store/.../bin/darwin-subsystem-linux-firefox-runner /Users/.../Library/Caches/waycompose/session-501`.
  It must accept the guest executable and arguments. The prebuilt Linux ELF
  uses the interpreter and RUNPATH from papa's arm64 vkmark package. Deploy
  that package closure with the matching stack. Optional overrides are
  `BENCH_HL_VULKAN_LIB`, `BENCH_HL_VK` (guest-visible path) and `BENCH_MAC_VK`.
* **mac-firefox** launches /Applications/Firefox.app/Contents/MacOS/firefox.
  **hl-firefox** launches ~/.local/bin/darwin-subsystem-linux-firefox. Override with
  `BENCH_MAC_FIREFOX` or `BENCH_HL_FIREFOX`. Each gets a disposable HOME,
  XDG paths and explicit -profile. The HyperLinux wrapper needs a running
  Waycompose session. The temporary HOME links only its session directory.
* **android-vk**, **android-apk** and **android-browser** require an already
  booted darwin-subsystem-linux-lepton. Set `BENCH_LEPTON` for a nonstandard launcher.
  The shell must have access to Android services, logcat and host loopback.
  The runner follows HL_ANDROID_DIR and HL_ANDROID_DATA for staging through
  /data/local/tmp. The standalone ELF uses Android libvulkan.so. The APK
  installs with pm install -r, uses am start with test, width, height and a
  random run_id, and returns JSON via WCPerfBench logcat. It is force-stopped
  after the run and remains installed. Keep the local debug key for upgrades.
  GLES scenes mirror WebGL workloads. The browser package defaults to
  com.android.chrome. Set `BENCH_ANDROID_BROWSER` to an idle, initialized
  browser package accepting ACTION_VIEW. A running browser is left alone.
  The runner force-stops the dedicated browser it launched.
* **glmark2 and vkmark** use the guest fixture's glmark2-es2-wayland and
  vkmark --winsys wayland. Set `BENCH_HL_GLMARK2` and `BENCH_HL_VKMARK` to
  guest store paths if multiple versions exist. The stock Nixpkgs recipes
  declare Linux-only platforms. No Darwin ports are bundled. Supply existing
  native ports via `BENCH_MAC_GLMARK2` and `BENCH_MAC_VKMARK` or PATH.
  Both sides receive --size WxH and -b scene:duration=3.0. Native ports must
  report actual pixels as Framebuffer Size: WxH, Swapchain Extent: WxH or
  BENCH_FRAMEBUFFER=WxH from a measured drawable. Logical window size alone
  cannot establish Retina parity. Guest glmark2 reports Surface Size. Guest
  vkmark uses Wayland buffer creation traces, which can add logging overhead.
  Missing evidence gives RESOLUTION_UNVERIFIED. Different dimensions give
  RESOLUTION_MISMATCH. Neither can pass comparison.

## Build and verification on papa

From this directory, with the repo's Darwin cross-clang, Linux arm64 GCC and
guest vkmark already realized in the store, run

```sh
CC=cc ./build.sh
./vk_microbench --list
./vk_microbench --self-check
./vk_microbench --test vk-upload-bw --iters 20 --warmup 3
./build-cross.sh
nix shell nixpkgs#python3 nixpkgs#jdk17 nixpkgs#curl nixpkgs#patchelf nixpkgs#pkg-config nixpkgs#zlib.dev -c bash android-apk/build-apk.sh
./package.sh
python3 -m py_compile *.py android-apk/prepare.py
python3 -m unittest -v
sed -n '/^<script>$/,/^<\/script>$/p' web/bench.html | sed '1d;$d' | node --check
```

Override DARWIN_CC, LINUX_CC and GUEST_VKMARK as needed. The APK script uses
Python 3.11+, JDK 17, Google build-tools 35, platform 35 and NDK r27c. It
downloads the Linux archives under android-apk/.tools, verifies the hashes
from Nixpkgs androidenv/repo.json, patches NixOS tool interpreters and verifies
the signed APK. Ensure the host zlib shared library is in LD_LIBRARY_PATH if
pkg-config finds a static zlib. Transfer only perf-bench-runner.tar.gz and
extract in a writable directory. It excludes the toolchain and debug key.

The generated headers are checked in with the source. Regenerate with
`python3 shaders.py` (glslangValidator and spirv-val) and
`python3 subset.py /path/to/vulkan_core.h > vk_min.inc.c` (Vulkan-Headers 1.4.363).
The reduced ABI is 64-bit only. The standalone page server prints its loopback
URL before waiting for a single JSON POST. Append ?test=webgl-frag-alu&run_id=demo
to the URL. WebGPU unavailable returns skip.
