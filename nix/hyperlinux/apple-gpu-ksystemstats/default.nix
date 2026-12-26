# Pure Linux ksystemstats SensorPlugin for generic DRM sysfs GPU telemetry.
# Cross-compiled on x86_64-linux for aarch64-linux using host Qt6 `moc` and
# target `guestApps.kdePackages.{qtbase,kcoreaddons,libksysguard}` headers/libs.
{
  pkgs,
  guest,
  guestApps,
}:
let
  qtDev = guestApps.kdePackages.qtbase.dev or guestApps.kdePackages.qtbase;
  qtLib = guestApps.kdePackages.qtbase.out or guestApps.kdePackages.qtbase;
  qtDeclDev = guestApps.kdePackages.qtdeclarative.dev or guestApps.kdePackages.qtdeclarative;
  qtDeclLib = guestApps.kdePackages.qtdeclarative.out or guestApps.kdePackages.qtdeclarative;
  kcoreDev = guestApps.kdePackages.kcoreaddons.dev or guestApps.kdePackages.kcoreaddons;
  kcoreLib = guestApps.kdePackages.kcoreaddons.out or guestApps.kdePackages.kcoreaddons;
  ksysDev = guestApps.kdePackages.libksysguard.dev or guestApps.kdePackages.libksysguard;
  ksysLib = guestApps.kdePackages.libksysguard.out or guestApps.kdePackages.libksysguard;
  hostQt = pkgs.kdePackages.qtbase;
in
guest.stdenv.mkDerivation {
  pname = "ksystemstats-plugin-drm-sysfs-gpu";
  version = "0.1.0";
  src = ./.;

  nativeBuildInputs = [ hostQt ];
  dontWrapQtApps = true;

  buildPhase = ''
    runHook preBuild

    MOC=""
    for candidate in \
      "${hostQt}/libexec/moc" \
      "${hostQt.dev or hostQt}/libexec/moc" \
      "${hostQt}/bin/moc"; do
      if [ -x "$candidate" ]; then
        MOC="$candidate"
        break
      fi
    done
    if [ -z "$MOC" ]; then
      echo "ksystemstats-plugin-drm-sysfs-gpu: host Qt6 moc not found" >&2
      exit 1
    fi

    INCLUDES=(
      -I.
      -I"${qtLib}/include"
      -I"${qtLib}/include/QtCore"
      -I"${qtLib}/include/QtDBus"
      -I"${qtDev}/include"
      -I"${qtDev}/include/QtCore"
      -I"${qtDev}/include/QtDBus"
      -I"${qtDeclLib}/include"
      -I"${qtDeclLib}/include/QtQml"
      -I"${qtDeclLib}/include/QtQmlIntegration"
      -I"${qtDeclDev}/include"
      -I"${qtDeclDev}/include/QtQml"
      -I"${qtDeclDev}/include/QtQmlIntegration"
      -I"${kcoreDev}/include"
      -I"${kcoreDev}/include/KF6"
      -I"${kcoreDev}/include/KF6/KCoreAddons"
      -I"${kcoreLib}/include"
      -I"${kcoreLib}/include/KF6"
      -I"${kcoreLib}/include/KF6/KCoreAddons"
      -I"${ksysDev}/include"
      -I"${ksysDev}/include/ksysguard"
      -I"${ksysDev}/include/ksysguard/systemstats"
      -I"${ksysDev}/include/ksysguard/formatter"
      -I"${ksysLib}/include"
    )

    "$MOC" \
      -DQT_NO_DEBUG \
      -DQT_CORE_LIB \
      -DQT_PLUGIN \
      "''${INCLUDES[@]}" \
      drm_sysfs_gpu.cpp \
      -o drm_sysfs_gpu.moc

    "$CXX" \
      -std=c++20 -O2 -fPIC -shared -Wall -Wextra -Werror -Wno-deprecated-declarations \
      -DQT_NO_DEBUG \
      -DQT_CORE_LIB \
      -DQT_PLUGIN \
      "''${INCLUDES[@]}" \
      drm_sysfs_gpu.cpp \
      -L"${ksysLib}/lib" \
      -L"${kcoreLib}/lib" \
      -L"${qtLib}/lib" \
      -Wl,-rpath,"${ksysLib}/lib:${kcoreLib}/lib:${qtLib}/lib" \
      -lKSysGuardSystemStats \
      -lKSysGuardFormatter \
      -lKF6CoreAddons \
      -lQt6DBus \
      -lQt6Core \
      -o ksystemstats_plugin_drm_sysfs_gpu.so

    runHook postBuild
  '';

  installPhase = ''
    runHook preInstall
    mkdir -p "$out/lib/qt-6/plugins/ksystemstats"
    cp ksystemstats_plugin_drm_sysfs_gpu.so "$out/lib/qt-6/plugins/ksystemstats/"
    runHook postInstall
  '';
}
