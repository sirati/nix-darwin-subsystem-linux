# Waycompose Android IME (`org.waycompose.ime/.WaycomposeImeService`) and
# companion Wayland `zwp_text_input_v3` + `.holes` IME proxy bridge.
#
# Outputs:
#   apk          - Signed, zipaligned WaycomposeIME.apk (v1 + v2 + v3 signatures)
#   bridge       - aarch64-linux wc-android-ime-bridge (or host if guest is null)
#   bridgeHost   - build-host wc-android-ime-bridge (for local testing/tooling)
#   protocolTest - Live Unix-socket + mock Wayland zwp_text_input_v3 + .holes test
#   all          - Combined output with apk + bridge
{
  pkgs,
  guest ? null,
  guestApps ? null,
  androidBuildToolsVersion ? "34.0.0",
  androidPlatformVersion ? "33",
}:
let
  lib = pkgs.lib;

  androidPkgs = import pkgs.path {
    system = pkgs.stdenv.buildPlatform.system;
    config = {
      allowUnfree = true;
      android_sdk.accept_license = true;
    };
  };

  androidComposition = androidPkgs.androidenv.composeAndroidPackages {
    buildToolsVersions = [ androidBuildToolsVersion ];
    platformVersions = [ androidPlatformVersion ];
    includeEmulator = false;
    includeSystemImages = false;
    includeNDK = false;
  };

  androidSdk = "${androidComposition.androidsdk}/libexec/android-sdk";
  buildTools = "${androidSdk}/build-tools/${androidBuildToolsVersion}";
  androidJar = "${androidSdk}/platforms/android-${androidPlatformVersion}/android.jar";
  jdk = androidPkgs.jdk17_headless;

  apk = pkgs.stdenvNoCC.mkDerivation {
    pname = "waycompose-android-ime-apk";
    version = "1.0.0";
    src = ./app;

    nativeBuildInputs = [
      jdk
      pkgs.zip
      pkgs.unzip
      pkgs.python3
    ];

    buildPhase = ''
      runHook preBuild

      export JAVA_HOME="${jdk}"
      export PATH="${jdk}/bin:${buildTools}:$PATH"
      export HOME="$TMPDIR"

      mkdir -p build/gen build/classes build/dex

      # 1. Compile Android resources into binary .flat archive
      aapt2 compile --dir res -o build/res.zip

      # 2. Link resources + AndroidManifest.xml into binary AXML + resources.arsc + R.java
      aapt2 link \
        -I "${androidJar}" \
        --manifest AndroidManifest.xml \
        --java build/gen \
        --min-sdk-version 26 \
        --target-sdk-version ${androidPlatformVersion} \
        -o build/unsigned-unaligned.apk \
        build/res.zip

      # 3. Compile Java sources strictly against Android API ${androidPlatformVersion}
      find src build/gen -name '*.java' | sort > build/sources.list
      javac \
        -source 11 -target 11 \
        -encoding UTF-8 \
        -Xlint:all,-options -Werror \
        -classpath "${androidJar}" \
        -d build/classes \
        @build/sources.list

      # 4. Translate JVM bytecode into Dalvik/ART classes.dex
      find build/classes -name '*.class' | sort > build/classes.list
      d8 \
        --release \
        --min-api 26 \
        --lib "${androidJar}" \
        --output build/dex \
        $(cat build/classes.list)

      # 5. Package classes.dex into the APK with deterministic timestamp
      touch -d @315532800 build/dex/classes.dex
      zip -q -j -9 build/unsigned-unaligned.apk build/dex/classes.dex

      # 6. 4-byte align uncompressed entries (required on Android 11+)
      zipalign -f -p 4 build/unsigned-unaligned.apk build/unsigned.apk

      # 7. Sign with APK Signature Scheme v1 + v2 + v3
      keytool -genkeypair -noprompt \
        -keystore build/waycompose-ime.p12 \
        -storetype PKCS12 \
        -storepass waycompose \
        -keypass waycompose \
        -alias waycompose-ime \
        -keyalg RSA \
        -keysize 2048 \
        -validity 10000 \
        -dname "CN=Waycompose IME, OU=Android, O=Waycompose, C=US"

      apksigner sign \
        --v1-signing-enabled true \
        --v2-signing-enabled true \
        --v3-signing-enabled true \
        --ks build/waycompose-ime.p12 \
        --ks-type PKCS12 \
        --ks-key-alias waycompose-ime \
        --ks-pass pass:waycompose \
        --key-pass pass:waycompose \
        --out build/WaycomposeIME.apk \
        build/unsigned.apk

      # 8. Built-in structural & signature verification
      apksigner verify --verbose --print-certs build/WaycomposeIME.apk
      aapt2 dump badging build/WaycomposeIME.apk
      dexdump -f build/dex/classes.dex | head -n 20

      python3 - build/WaycomposeIME.apk <<'PY'
import sys, zipfile

apk_path = sys.argv[1]
with zipfile.ZipFile(apk_path, "r") as zf:
    names = set(zf.namelist())
    for required in ("AndroidManifest.xml", "classes.dex", "resources.arsc"):
        assert required in names, f"Missing {required} in APK"
    assert any(n.startswith("META-INF/") and n.endswith(".RSA") for n in names), "Missing v1 RSA signature"
    axml = zf.read("AndroidManifest.xml")[:4]
    assert axml == b"\x03\x00\x08\x00", f"AndroidManifest.xml is not binary AXML: {axml!r}"
    dex_hdr = zf.read("classes.dex")[:8]
    assert dex_hdr.startswith(b"dex\n0") and dex_hdr.endswith(b"\x00"), f"Invalid DEX magic: {dex_hdr!r}"
    print(f"VERIFIED APK: entries={len(names)}, AXML={axml.hex()}, DEX={dex_hdr!r}")
PY

      runHook postBuild
    '';

    installPhase = ''
      runHook preInstall
      mkdir -p "$out/share/waycompose-ime"
      cp build/WaycomposeIME.apk "$out/share/waycompose-ime/WaycomposeIME.apk"
      ln -s share/waycompose-ime/WaycomposeIME.apk "$out/WaycomposeIME.apk"
      runHook postInstall
    '';
  };

  mkBridge =
    {
      stdenv,
      buildPackages,
      wayland,
      wayland-protocols,
      pnameSuffix ? "",
    }:
    stdenv.mkDerivation {
      pname = "wc-android-ime-bridge${pnameSuffix}";
      version = "0.1.0";
      dontUnpack = true;

      nativeBuildInputs = [ buildPackages.wayland-scanner ];
      buildInputs = [ wayland ];

      buildPhase = ''
        runHook preBuild
        xml="${wayland-protocols}/share/wayland-protocols/unstable/text-input/text-input-unstable-v3.xml"
        wayland-scanner client-header "$xml" text-input-unstable-v3-client-protocol.h
        wayland-scanner private-code "$xml" text-input-unstable-v3-protocol.c

        $CC -std=c11 -O2 -Wall -Wextra -Werror -D_POSIX_C_SOURCE=200809L -I. \
          ${./bridge/wc-android-ime-bridge.c} text-input-unstable-v3-protocol.c \
          -o wc-android-ime-bridge \
          -lwayland-client -lm
        runHook postBuild
      '';

      installPhase = ''
        runHook preInstall
        mkdir -p "$out/bin"
        cp wc-android-ime-bridge "$out/bin/wc-android-ime-bridge"
        runHook postInstall
      '';

      meta.mainProgram = "wc-android-ime-bridge";
    };

  bridgeHost = mkBridge {
    stdenv = pkgs.stdenv;
    buildPackages = pkgs;
    wayland = pkgs.wayland;
    wayland-protocols = pkgs.wayland-protocols;
    pnameSuffix = "-host";
  };

  bridge =
    if guest != null && guestApps != null then
      mkBridge {
        stdenv = guest.stdenv;
        buildPackages = pkgs;
        wayland = guestApps.wayland;
        wayland-protocols = guestApps.wayland-protocols;
      }
    else
      bridgeHost;

  protocolTest =
    pkgs.runCommand "wc-android-ime-protocol-test"
      {
        nativeBuildInputs = [ pkgs.python3 ];
      }
      ''
        python3 ${./bridge/test-bridge-protocol.py} ${bridgeHost}/bin/wc-android-ime-bridge | tee "$out"
      '';

  javaUnitTest =
    pkgs.runCommand "waycompose-android-ime-java-test"
      {
        nativeBuildInputs = [ jdk ];
      }
      ''
        mkdir -p src/org/waycompose/ime classes
        cp ${./app/src/org/waycompose/ime/JsonUtil.java} src/org/waycompose/ime/JsonUtil.java
        cp ${./app/test/org/waycompose/ime/JsonUtilTest.java} src/org/waycompose/ime/JsonUtilTest.java
        javac -source 11 -target 11 -encoding UTF-8 -Xlint:all,-options -Werror \
          -d classes \
          src/org/waycompose/ime/JsonUtil.java \
          src/org/waycompose/ime/JsonUtilTest.java
        java -cp classes org.waycompose.ime.JsonUtilTest | tee "$out"
      '';

  all = pkgs.symlinkJoin {
    name = "waycompose-android-ime";
    paths = [
      apk
      bridge
    ];
    passthru = {
      inherit
        apk
        bridge
        bridgeHost
        protocolTest
        javaUnitTest
        ;
    };
  };
in
{
  inherit
    apk
    bridge
    bridgeHost
    protocolTest
    javaUnitTest
    all
    ;
}
