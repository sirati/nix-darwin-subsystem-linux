# Cross-compiled FEX-Emu Windows PE translator DLLs (libwow64fex.dll for 32-bit
# i386 WoW64 and libarm64ecfex.dll for 64-bit x86_64 ARM64EC), ARM64EC+WoW64
# Wine 11.19 staging (--enable-archs=arm64ec,aarch64,i386), and Win32 GDI GUI
# probe executables (probe-i386.exe, probe-x86_64.exe).
#
# Everything builds natively on x86_64-linux (zero aarch64-linux binfmt needed):
# - PE DLLs and Windows test .exes use llvm-mingw-x86_64-20260421.
# - Wine host build tools use native x86_64-linux gcc.
# - Wine target ELF binaries/unixlibs cross-compile with aarch64-linux gcc
#   against stock aarch64-linux guestApps libraries, and Wine PE binaries
#   cross-compile with llvm-mingw-x86_64-20260421.
{
  pkgs,
  guest ? null,
  guestApps ? null,
}:
let
  lib = pkgs.lib;
  nixpkgsPath = pkgs.path;

  guestAppsPkgs =
    if guestApps != null then
      guestApps
    else
      import nixpkgsPath {
        system = "aarch64-linux";
        config.allowUnfree = true;
      };

  guestCross =
    if guest != null then
      guest
    else
      import nixpkgsPath {
        localSystem = pkgs.stdenv.hostPlatform.system;
        crossSystem = "aarch64-linux";
        crossOverlays = [
          (_final: prev: {
            gcc16 = prev.gcc16.override {
              cc = prev.gcc16.cc.overrideAttrs (old: {
                configureFlags = (old.configureFlags or [ ]) ++ [ "--disable-werror" ];
              });
            };
          })
        ];
        config.allowUnfree = true;
      };

  # Prebuilt llvm-mingw-x86_64-20260421 from pinned nixpkgs.
  # Add libzstd (wanted by libLLVM.so.22.1 / lld) and ncurses/xz (wanted by lldb),
  # and ignore lldb's optional Ubuntu libxml2.so.2 soname.
  llvmMingw =
    (pkgs.callPackage "${nixpkgsPath}/pkgs/applications/emulators/wine/llvm-mingw.nix" { })
    .overrideAttrs
      (old: {
        buildInputs = (old.buildInputs or [ ]) ++ [
          pkgs.zstd
          pkgs.xz
          pkgs.ncurses
        ];
        autoPatchelfIgnoreMissingDeps = (old.autoPatchelfIgnoreMissingDeps or [ ]) ++ [
          "libxml2.so.2"
        ];
      });

  fexPkg = guestAppsPkgs.fex;
  fexSrc = fexPkg.src;
  fexVersion = fexPkg.version;

  mkFexWindowsDll =
    {
      pname,
      mingwTriple,
      dllName,
    }:
    pkgs.stdenvNoCC.mkDerivation {
      inherit pname;
      version = fexVersion;
      src = fexSrc;

      nativeBuildInputs = [
        pkgs.cmake
        pkgs.ninja
        pkgs.python3
        llvmMingw
      ];

      dontStrip = true;
      dontPatchELF = true;

      postUnpack = ''
        chmod -R u+w "$sourceRoot"
        # nixpkgs' fex.src omits these three submodules because Linux FEX links
        # system packages; populate them from the already-pinned nixpkgs sources
        # so the MinGW PE build compiles them statically into the DLL.
        rm -rf "$sourceRoot/External/fmt" "$sourceRoot/External/xxhash" "$sourceRoot/External/range-v3"
        cp -r ${pkgs.fmt.src} "$sourceRoot/External/fmt"
        cp -r ${pkgs.xxhash.src} "$sourceRoot/External/xxhash"
        cp -r ${pkgs.range-v3.src} "$sourceRoot/External/range-v3"
        chmod -R u+w "$sourceRoot/External/fmt" "$sourceRoot/External/xxhash" "$sourceRoot/External/range-v3"
      '';

      postPatch = ''
        substituteInPlace FEXCore/include/git_version.h.in \
          --replace-fail "@GIT_HASH_ARRAY@" "" \
          --replace-fail "@GIT_DESCRIBE_STRING@" "FEX-${fexVersion}"
        substituteInPlace Data/CMake/toolchain_mingw.cmake \
          --replace-fail "\''${MINGW_TRIPLE}-" "${llvmMingw}/bin/\''${MINGW_TRIPLE}-"
      '';

      cmakeFlags = [
        "-GNinja"
        "-DCMAKE_BUILD_TYPE=Release"
        "-DCMAKE_TOOLCHAIN_FILE=Data/CMake/toolchain_mingw.cmake"
        "-DMINGW_TRIPLE=${mingwTriple}"
        "-DCMAKE_AR=${llvmMingw}/bin/${mingwTriple}-ar"
        "-DCMAKE_RANLIB=${llvmMingw}/bin/${mingwTriple}-ranlib"
        "-DENABLE_LTO=False"
        "-DENABLE_ASSERTIONS=False"
        "-DBUILD_TESTING=False"
        "-DENABLE_JEMALLOC_GLIBC_ALLOC=False"
        "-DENABLE_CCACHE=False"
        "-DTUNE_ARCH=generic"
        "-DTUNE_CPU=none"
        "-DRANGES_NATIVE=OFF"
        "-DOVERRIDE_VERSION=FEX-${fexVersion}"
        "-DOVERRIDE_HASH=0"
      ];

      # Skip FEXOfflineCompiler; build only the requested translator DLL target.
      ninjaFlags = [
        (if mingwTriple == "arm64ec-w64-mingw32" then "arm64ecfex" else "wow64fex")
      ];

      installPhase = ''
        runHook preInstall
        mkdir -p "$out/lib/wine/aarch64-windows"
        cp "Bin/${dllName}" "$out/lib/wine/aarch64-windows/${dllName}"
        runHook postInstall
      '';
    };

  libwow64fex = mkFexWindowsDll {
    pname = "fex-libwow64fex";
    mingwTriple = "aarch64-w64-mingw32";
    dllName = "libwow64fex.dll";
  };

  libarm64ecfex = mkFexWindowsDll {
    pname = "fex-libarm64ecfex";
    mingwTriple = "arm64ec-w64-mingw32";
    dllName = "libarm64ecfex.dll";
  };

  # Optional Linux ARM64 UnixLib helpers for FEX PE DLLs (libwow64fex.so and
  # libarm64ecfex.so), cross-compiled natively on x86_64-linux.
  fexUnixLibs = guestCross.stdenv.mkDerivation {
    pname = "fex-wine-unixlibs";
    version = fexVersion;
    src = fexSrc;

    dontConfigure = true;

    buildPhase = ''
      runHook preBuild
      for libname in libwow64fex.so libarm64ecfex.so; do
        $CXX -std=c++20 -O2 -fPIC -shared \
          -I Source/Windows/Common \
          Source/Windows/UnixLib/FEXUnixLib.cpp \
          -lrt -o "$libname"
      done
      runHook postBuild
    '';

    installPhase = ''
      runHook preInstall
      mkdir -p "$out/lib/wine/aarch64-unix"
      cp libwow64fex.so libarm64ecfex.so "$out/lib/wine/aarch64-unix/"
      runHook postInstall
    '';
  };

  fexDlls = pkgs.runCommand "fex-wine-dlls-${fexVersion}" { } ''
    mkdir -p "$out/lib/wine/aarch64-windows" "$out/lib/wine/aarch64-unix"
    cp ${libwow64fex}/lib/wine/aarch64-windows/libwow64fex.dll "$out/lib/wine/aarch64-windows/"
    cp ${libarm64ecfex}/lib/wine/aarch64-windows/libarm64ecfex.dll "$out/lib/wine/aarch64-windows/"
    cp ${fexUnixLibs}/lib/wine/aarch64-unix/libwow64fex.so "$out/lib/wine/aarch64-unix/"
    cp ${fexUnixLibs}/lib/wine/aarch64-unix/libarm64ecfex.so "$out/lib/wine/aarch64-unix/"
  '';

  # Real 32-bit i386 and 64-bit x86_64 Windows Win32 GDI GUI probe binaries.
  wineTestExes = pkgs.stdenvNoCC.mkDerivation {
    pname = "darwin-subsystem-linux-wine-gui-probes";
    version = "0.1.0";
    dontUnpack = true;
    dontConfigure = true;
    dontStrip = true;
    dontPatchELF = true;

    nativeBuildInputs = [ llvmMingw ];

    buildPhase = ''
      runHook preBuild
      i686-w64-mingw32-clang -std=c11 -O2 -Wall -Wextra -Werror \
        -mconsole -static \
        ${./wine-gui-probe.c} -lgdi32 -luser32 -o probe-i386.exe
      x86_64-w64-mingw32-clang -std=c11 -O2 -Wall -Wextra -Werror \
        -mconsole -static \
        ${./wine-gui-probe.c} -lgdi32 -luser32 -o probe-x86_64.exe
      runHook postBuild
    '';

    installPhase = ''
      runHook preInstall
      mkdir -p "$out/bin"
      cp probe-i386.exe probe-x86_64.exe "$out/bin/"
      runHook postInstall
    '';
  };

  # Pinned Wine 11.19 staging sources from hyperlinux-runtime-nixpkgs.
  wineSources = pkgs.callPackage "${nixpkgsPath}/pkgs/applications/emulators/wine/sources.nix" { };
  wineSrc = wineSources.unstable;
  wineStaging = wineSrc.staging;

  wineStagingPrePatch = ''
    patchShebangs tools
    cp -r ${wineStaging}/patches ${wineStaging}/staging .
    chmod -R u+w patches staging
    patchShebangs ./patches/gitapply.sh
    python3 ./staging/patchinstall.py DESTDIR="$PWD" --all ${
      lib.concatMapStringsSep " " (ps: "-W ${ps}") wineStaging.disabledPatchsets
    }
  '';

  # Host x86_64 Wine build tools (makedep, winebuild, widl, wrc, wmc, etc.)
  # required by Wine's --with-wine-tools when cross-compiling for aarch64-linux.
  wineTools = pkgs.stdenv.mkDerivation {
    pname = "wine-staging-tools";
    version = wineSrc.version;
    src = wineSrc;
    patches = wineSrc.patches;

    nativeBuildInputs = [
      pkgs.autoconf
      pkgs.bison
      pkgs.flex
      pkgs.gettext
      pkgs.gitMinimal
      pkgs.hexdump
      pkgs.perl
      pkgs.pkg-config
      pkgs.python3
    ];

    buildInputs = [
      pkgs.freetype
      pkgs.gettext
    ];

    prePatch = wineStagingPrePatch;

    configureFlags = [
      "--enable-win64"
      "--enable-archs=none"
      "--without-x"
      "--with-freetype"
      "--without-mingw"
      "--without-wayland"
      "--without-vulkan"
      "--without-opengl"
      "--without-alsa"
      "--without-pulse"
      "--without-dbus"
      "--without-udev"
      "--without-gnutls"
      "--without-ffmpeg"
      "--without-gstreamer"
      "--without-pcsclite"
    ];

    buildFlags = [ "__tooldeps__" ];
    enableParallelBuilding = true;
    doCheck = false;
    dontStrip = true;

    installPhase = ''
      runHook preInstall
      mkdir -p "$out/share/wine"
      cp -a tools include libs nls Makefile "$out/"
      ln -s "$out/nls" "$out/share/wine/nls"
      runHook postInstall
    '';
  };

  # Target aarch64-linux runtime & development libraries from stock guestApps.
  wineTargetBuildInputs = with guestAppsPkgs; [
    freetype
    libunwind
    libcap
    util-linux
    # Graphics / windowing
    wayland
    wayland.dev
    wayland-protocols
    libxkbcommon
    libxkbcommon.dev
    libgbm
    libGL
    libGLU
    libdrm
    vulkan-loader
    vulkan-headers
    libx11
    libxcomposite
    libxcursor
    libxext
    libxfixes
    libxi
    libxrandr
    libxrender
    libxxf86vm
    libxinerama
    # Audio / fonts / crypto / system
    fontconfig
    libpulseaudio
    alsa-lib
    openssl
    gnutls
    dbus
    udev
    SDL2
    libusb1
    ncurses
    cairo
    cups
    ffmpeg-headless
  ];

  # ARM64EC + WoW64 Wine 11.19 staging cross-compiled on x86_64-linux for
  # aarch64-linux, bundling libwow64fex.dll and libarm64ecfex.dll and wiring
  # wine.inf to default Wow64\x86 -> libwow64fex.dll and Wow64\amd64 ->
  # libarm64ecfex.dll.
  wineArm64ec = guestCross.stdenv.mkDerivation (finalAttrs: {
    pname = "wine-arm64ec-staging";
    version = wineSrc.version;
    src = wineSrc;
    patches = wineSrc.patches;

    strictDeps = true;

    nativeBuildInputs = [
      pkgs.autoconf
      pkgs.bison
      pkgs.flex
      pkgs.fontforge
      pkgs.gettext
      pkgs.gitMinimal
      pkgs.hexdump
      pkgs.makeWrapper
      pkgs.perl
      pkgs.python3
      pkgs.wayland-scanner
      guestCross.buildPackages.pkg-config
      llvmMingw
    ];

    buildInputs = wineTargetBuildInputs;

    prePatch = wineStagingPrePatch;

    postPatch = ''
      # Default fresh ARM64 Wine prefixes to FEX translator DLLs rather than
      # Wine's unimplemented xtajit / xtajit64 stubs.
      substituteInPlace loader/wine.inf.in \
        --replace-fail 'HKLM,Software\Microsoft\Wow64\amd64,,2,"xtajit64.dll"' \
                       'HKLM,Software\Microsoft\Wow64\amd64,,2,"libarm64ecfex.dll"' \
        --replace-fail 'HKLM,Software\Microsoft\Wow64\x86,,2,"xtajit.dll"' \
                       'HKLM,Software\Microsoft\Wow64\x86,,2,"libwow64fex.dll"'
    '';

    configureFlags = [
      "--enable-archs=arm64ec,aarch64,i386"
      "--with-wine-tools=${wineTools}"
      "--with-mingw=llvm-mingw"
      "--with-wayland"
      "--with-vulkan"
      "--with-x"
      "--with-opengl"
      "--with-pulse"
      "--with-fontconfig"
      "--with-freetype"
      "--disable-tests"
    ];

    # Ensure configure finds wayland-protocols XMLs and guestApps pkg-config
    # entries cleanly while cross-compiling.
    preConfigure = ''
      export PKG_CONFIG_PATH="${
        lib.makeSearchPathOutput "dev" "lib/pkgconfig" wineTargetBuildInputs
      }:${
        lib.makeSearchPathOutput "dev" "share/pkgconfig" wineTargetBuildInputs
      }''${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}"
      export ac_cv_prog_WAYLAND_SCANNER="${pkgs.wayland-scanner}/bin/wayland-scanner"
    '';

    # Match nixpkgs wine/base.nix RPATH policy so dlopen'd ARM64 Linux libs
    # resolve directly from the Nix store without LD_LIBRARY_PATH.
    env.NIX_LDFLAGS = toString (
      map (path: "-rpath " + path) (
        map (x: "${lib.getLib x}/lib") ([ guestCross.stdenv.cc.cc ] ++ finalAttrs.buildInputs)
        ++ [
          "${lib.getLib guestAppsPkgs.libpulseaudio}/lib/pulseaudio"
          "${lib.getLib guestAppsPkgs.wayland-protocols}/share/wayland-protocols"
        ]
      )
    );
    env.NIX_CFLAGS_COMPILE = "";

    dontPatchELF = true;
    dontStrip = true;
    doCheck = false;
    enableParallelBuilding = true;

    hardeningDisable = [
      "bindnow"
      "stackclashprotection"
      "format"
    ];

    postInstall = ''
      mkdir -p "$out/lib/wine/aarch64-windows" "$out/lib/wine/aarch64-unix"
      cp ${libwow64fex}/lib/wine/aarch64-windows/libwow64fex.dll \
         "$out/lib/wine/aarch64-windows/libwow64fex.dll"
      cp ${libarm64ecfex}/lib/wine/aarch64-windows/libarm64ecfex.dll \
         "$out/lib/wine/aarch64-windows/libarm64ecfex.dll"
      cp ${fexUnixLibs}/lib/wine/aarch64-unix/libwow64fex.so \
         "$out/lib/wine/aarch64-unix/libwow64fex.so"
      cp ${fexUnixLibs}/lib/wine/aarch64-unix/libarm64ecfex.so \
         "$out/lib/wine/aarch64-unix/libarm64ecfex.so"
    '';

    meta = {
      description = "Wine 11.19 staging cross-compiled for ARM64 Linux with ARM64EC + WoW64 and FEX translator DLLs";
      mainProgram = "wine";
      platforms = [ "aarch64-linux" ];
    };
  });
in
{
  inherit
    llvmMingw
    libwow64fex
    libarm64ecfex
    fexUnixLibs
    fexDlls
    wineTools
    wineArm64ec
    wineTestExes
    ;
}
