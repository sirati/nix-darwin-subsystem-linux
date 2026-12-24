# Native inline KDE 6 KQuickConfigModule for Waycompose macOS Hardware Settings.
# Cross-compiled on x86_64-linux for aarch64-linux using host Qt6 `moc`/`rcc` and
# target `guestApps.kdePackages.{qtbase,qtdeclarative,kcmutils,kcoreaddons,ki18n}`.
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
  kcmDev = guestApps.kdePackages.kcmutils.dev or guestApps.kdePackages.kcmutils;
  kcmLib = guestApps.kdePackages.kcmutils.out or guestApps.kdePackages.kcmutils;
  kcoreDev = guestApps.kdePackages.kcoreaddons.dev or guestApps.kdePackages.kcoreaddons;
  kcoreLib = guestApps.kdePackages.kcoreaddons.out or guestApps.kdePackages.kcoreaddons;
  ki18nDev = guestApps.kdePackages.ki18n.dev or guestApps.kdePackages.ki18n;
  ki18nLib = guestApps.kdePackages.ki18n.out or guestApps.kdePackages.ki18n;
  hostQt = pkgs.kdePackages.qtbase;
  hostQtDev = pkgs.kdePackages.qtbase.dev or pkgs.kdePackages.qtbase;
in
guest.stdenv.mkDerivation {
  pname = "kcm-waycompose-hardware";
  version = "0.1.0";
  src = ./.;

  nativeBuildInputs = [ hostQt hostQtDev ];
  dontWrapQtApps = true;

  buildPhase = ''
    runHook preBuild

    find_qt_tool() {
      local tool="$1"
      for candidate in \
        "${hostQt}/libexec/$tool" \
        "${hostQtDev}/libexec/$tool" \
        "${hostQt}/bin/$tool" \
        "${hostQtDev}/bin/$tool"; do
        if [ -x "$candidate" ]; then
          printf '%s' "$candidate"
          return 0
        fi
      done
      echo "kcm-waycompose-hardware: host Qt6 $tool not found" >&2
      return 1
    }

    MOC="$(find_qt_tool moc)"
    RCC="$(find_qt_tool rcc)"

    INCLUDES=(
      -I.
      -I"${qtLib}/include"
      -I"${qtLib}/include/QtCore"
      -I"${qtLib}/include/QtDBus"
      -I"${qtLib}/include/QtGui"
      -I"${qtDev}/include"
      -I"${qtDev}/include/QtCore"
      -I"${qtDev}/include/QtDBus"
      -I"${qtDev}/include/QtGui"
      -I"${qtDeclLib}/include"
      -I"${qtDeclLib}/include/QtQml"
      -I"${qtDeclLib}/include/QtQmlIntegration"
      -I"${qtDeclLib}/include/QtQuick"
      -I"${qtDeclDev}/include"
      -I"${qtDeclDev}/include/QtQml"
      -I"${qtDeclDev}/include/QtQmlIntegration"
      -I"${qtDeclDev}/include/QtQuick"
      -I"${kcmDev}/include"
      -I"${kcmDev}/include/KF6"
      -I"${kcmDev}/include/KF6/KCMUtils"
      -I"${kcmDev}/include/KF6/KCMUtilsCore"
      -I"${kcmDev}/include/KF6/KCMUtilsQuick"
      -I"${kcmLib}/include"
      -I"${kcmLib}/include/KF6"
      -I"${kcmLib}/include/KF6/KCMUtilsCore"
      -I"${kcmLib}/include/KF6/KCMUtilsQuick"
      -I"${kcoreDev}/include"
      -I"${kcoreDev}/include/KF6"
      -I"${kcoreDev}/include/KF6/KCoreAddons"
      -I"${kcoreLib}/include"
      -I"${kcoreLib}/include/KF6"
      -I"${kcoreLib}/include/KF6/KCoreAddons"
      -I"${ki18nDev}/include"
      -I"${ki18nDev}/include/KF6"
      -I"${ki18nDev}/include/KF6/KI18n"
      -I"${ki18nLib}/include"
      -I"${ki18nLib}/include/KF6"
      -I"${ki18nLib}/include/KF6/KI18n"
    )

    MOC_DEFS=(
      -DQT_NO_DEBUG
      -DQT_CORE_LIB
      -DQT_DBUS_LIB
      -DQT_GUI_LIB
      -DQT_QML_LIB
      -DQT_QUICK_LIB
      -DQT_PLUGIN
    )

    "$MOC" "''${MOC_DEFS[@]}" "''${INCLUDES[@]}" \
      kcm_waycompose_hardware.h \
      -o moc_kcm_waycompose_hardware.cpp

    "$MOC" "''${MOC_DEFS[@]}" "''${INCLUDES[@]}" \
      kcm_waycompose_hardware.cpp \
      -o kcm_waycompose_hardware.moc

    "$RCC" --name kcm_waycompose_hardware \
      kcm_waycompose_hardware.qrc \
      -o qrc_kcm_waycompose_hardware.cpp

    "$CXX" \
      -std=c++20 -O2 -fPIC -shared -Wall -Wextra -Werror -Wno-deprecated-declarations \
      "''${MOC_DEFS[@]}" \
      "''${INCLUDES[@]}" \
      kcm_waycompose_hardware.cpp \
      moc_kcm_waycompose_hardware.cpp \
      qrc_kcm_waycompose_hardware.cpp \
      -L"${kcmLib}/lib" \
      -L"${kcoreLib}/lib" \
      -L"${ki18nLib}/lib" \
      -L"${qtDeclLib}/lib" \
      -L"${qtLib}/lib" \
      -Wl,-rpath,"${kcmLib}/lib:${kcoreLib}/lib:${ki18nLib}/lib:${qtDeclLib}/lib:${qtLib}/lib" \
      -Wl,--no-undefined \
      -lKF6KCMUtilsQuick \
      -lKF6KCMUtilsCore \
      -lKF6CoreAddons \
      -lKF6I18n \
      -lQt6Quick \
      -lQt6Qml \
      -lQt6DBus \
      -lQt6Gui \
      -lQt6Core \
      -o kcm_waycompose_hardware.so

    runHook postBuild
  '';

  installPhase = ''
    runHook preInstall
    mkdir -p "$out/lib/qt-6/plugins/plasma/kcms/systemsettings" "$out/share/applications"
    cp kcm_waycompose_hardware.so "$out/lib/qt-6/plugins/plasma/kcms/systemsettings/"
    cp kcm_waycompose_hardware.desktop "$out/share/applications/"
    runHook postInstall
  '';
}
