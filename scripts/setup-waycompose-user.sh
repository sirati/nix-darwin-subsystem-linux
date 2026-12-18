#!/usr/bin/env bash
# Provision a dedicated offline, non-Apple-ID macOS user (default: waycompose-linux)
# for Sole-WM Waycompose Linux desktop sessions.
#
# Safety guarantees:
#   - Refuses to modify `sirati`, system accounts, any currently logged-in user,
#     or any account with a linked Apple ID / iCloud account.
#   - Applies all Dock/MenuBar/gesture/hotkey defaults strictly to the target user.
#   - Validates /etc/sudoers.d/waycompose-pmset with `visudo -cf` before installing.
#   - Idempotent and supports `--dry-run`, `--uninstall`, and `--escape-info`.
set -euo pipefail

TARGET_USER="waycompose-linux"
DE_LAUNCHER=""
DRY_RUN=0
ACTION="install"
DELETE_USER=0
FULL_NAME="Waycompose Linux"
SUDOERS_FILE="/etc/sudoers.d/waycompose-pmset"
PLIST_LABEL="org.waycompose.desktop"

usage() {
  cat <<'EOF'
Usage: setup-waycompose-user.sh [OPTIONS] [username]

Options:
  --user <name>     Target macOS username (default: waycompose-linux)
  --de <path>       Desktop launcher path inside target user's LaunchAgent
                    (default: /Users/<username>/.local/bin/darwin-subsystem-linux-gnome)
  --dry-run         Print all actions without modifying the system
  --uninstall       Remove LaunchAgent plist and scoped sudoers rule
  --delete-user     With --uninstall, also remove the macOS user via sysadminctl
  --escape-info     Print the 3-tier Sole-WM escape hatch guide and exit
  -h, --help        Show this help message

Environment:
  WC_USER_PASSWORD  Optional password for initial user creation (otherwise
                    prompts interactively or lets sysadminctl prompt)
EOF
}

print_escape_info() {
  local user="$1"
  cat <<EOF
=== Waycompose Sole-WM 3-Tier Escape Hatch ($user) ===

Tier 1 — Fast User Switching (instant, keeps Linux desktop alive):
  Press: Ctrl + Option + Command + Escape
  Returns immediately to the macOS Login Window / primary user (sirati).

Tier 2 — Clean Compositor Exit (stops Waycompose without respawn):
  Press: Ctrl + Option + Command + Shift + Escape
  Exits the Waycompose compositor cleanly with status 0. Because the
  LaunchAgent sets KeepAlive = { SuccessfulExit = false }, launchd will NOT
  respawn it, returning you to the normal macOS desktop for $user.

Tier 3 — Remote SSH Recovery (works even if input is frozen):
  From another machine:
    ssh <admin>@<mac-host>
    uid=\$(id -u $user)
    sudo launchctl bootout gui/\$uid/$PLIST_LABEL
    sudo pkill -u $user -f 'waycompose|sv-guest|hyperlinux' || true
EOF
}

POSITIONAL=()
while [[ $# -gt 0 ]]; do
  case "$1" in
    --user)
      [[ $# -ge 2 ]] || { echo "error: --user requires an argument" >&2; exit 2; }
      TARGET_USER="$2"
      shift 2
      ;;
    --de)
      [[ $# -ge 2 ]] || { echo "error: --de requires an argument" >&2; exit 2; }
      DE_LAUNCHER="$2"
      shift 2
      ;;
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    --uninstall)
      ACTION="uninstall"
      shift
      ;;
    --delete-user)
      DELETE_USER=1
      shift
      ;;
    --escape-info)
      ACTION="escape-info"
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    --)
      shift
      while [[ $# -gt 0 ]]; do POSITIONAL+=("$1"); shift; done
      ;;
    -*)
      echo "error: unknown option: $1" >&2
      usage >&2
      exit 2
      ;;
    *)
      POSITIONAL+=("$1")
      shift
      ;;
  esac
done

if [[ ${#POSITIONAL[@]} -gt 1 ]]; then
  echo "error: expected at most one username argument" >&2
  usage >&2
  exit 2
fi
if [[ ${#POSITIONAL[@]} -eq 1 ]]; then
  TARGET_USER="${POSITIONAL[0]}"
fi

if [[ "$ACTION" == "escape-info" ]]; then
  print_escape_info "$TARGET_USER"
  exit 0
fi

# Validate target username format and enforce hard safety refusals.
if [[ ! "$TARGET_USER" =~ ^[a-z][a-z0-9_-]{0,30}$ ]]; then
  echo "error: invalid username '$TARGET_USER' (must match ^[a-z][a-z0-9_-]{0,30}\$)" >&2
  exit 2
fi

case "$TARGET_USER" in
  sirati|root|daemon|nobody|Shared|Guest|_*|admin|administrator)
    echo "REFUSED: will not modify protected account '$TARGET_USER'." >&2
    exit 1
    ;;
esac

if [[ -n "${SUDO_USER:-}" && "$TARGET_USER" == "$SUDO_USER" ]]; then
  echo "REFUSED: will not modify invoking SUDO_USER '$SUDO_USER'." >&2
  exit 1
fi
if [[ "$TARGET_USER" == "$(id -un)" ]]; then
  echo "REFUSED: will not modify current user '$TARGET_USER'." >&2
  exit 1
fi

if [[ "$(uname -s)" == "Darwin" ]]; then
  console_user=$(stat -f %Su /dev/console 2>/dev/null || true)
  if [[ -n "$console_user" && "$console_user" != "loginwindow" && "$console_user" != "root" && "$TARGET_USER" == "$console_user" ]]; then
    echo "REFUSED: will not modify currently logged-in GUI user '$console_user'." >&2
    exit 1
  fi
fi

TARGET_HOME="/Users/$TARGET_USER"
if [[ -z "$DE_LAUNCHER" ]]; then
  DE_LAUNCHER="$TARGET_HOME/.local/bin/darwin-subsystem-linux-gnome"
fi
PLIST_PATH="$TARGET_HOME/Library/LaunchAgents/$PLIST_LABEL.plist"

check_no_apple_id() {
  local user="$1"
  local home="$2"
  if [[ "$(uname -s)" != "Darwin" ]]; then
    return 0
  fi
  if command -v dscl >/dev/null 2>&1; then
    local linked
    linked=$(dscl . -read "/Users/$user" dsAttrTypeNative:LinkedIdentity 2>/dev/null || true)
    if [[ -n "$linked" ]] && grep -qiE 'appleid|icloud|com\.apple\.idms' <<<"$linked"; then
      echo "REFUSED: '$user' has an Apple ID LinkedIdentity in Directory Services." >&2
      exit 1
    fi
    local apple_id
    apple_id=$(dscl . -read "/Users/$user" AppleMetaNodeLocation 2>/dev/null || true)
    if [[ -f "$home/Library/Preferences/MobileMeAccounts.plist" ]]; then
      if /usr/libexec/PlistBuddy -c "Print :Accounts:0:AccountID" \
        "$home/Library/Preferences/MobileMeAccounts.plist" >/dev/null 2>&1; then
        echo "REFUSED: '$user' has an active iCloud/Apple ID in MobileMeAccounts.plist." >&2
        exit 1
      fi
    fi
  fi
}

run_cmd() {
  if [[ "$DRY_RUN" -eq 1 ]]; then
    printf '[dry-run]'
    printf ' %q' "$@"
    printf '\n'
  else
    "$@"
  fi
}

run_as_target() {
  if [[ "$DRY_RUN" -eq 1 ]]; then
    printf '[dry-run] sudo -u %q env HOME=%q' "$TARGET_USER" "$TARGET_HOME"
    printf ' %q' "$@"
    printf '\n'
  else
    sudo -u "$TARGET_USER" env HOME="$TARGET_HOME" "$@"
  fi
}

render_launchagent_plist() {
  cat <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>${PLIST_LABEL}</string>
  <key>LimitLoadToSessionType</key>
  <string>Aqua</string>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <dict>
    <key>SuccessfulExit</key>
    <false/>
  </dict>
  <key>EnvironmentVariables</key>
  <dict>
    <key>HOME</key>
    <string>${TARGET_HOME}</string>
    <key>WC_MAC_SOLE_WM</key>
    <string>1</string>
    <key>WC_HL_MACOS_APP_SEPARATION</key>
    <string>0</string>
    <key>PATH</key>
    <string>${TARGET_HOME}/.local/bin:/nix/var/nix/profiles/default/bin:/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin</string>
  </dict>
  <key>ProgramArguments</key>
  <array>
    <string>${DE_LAUNCHER}</string>
  </array>
  <key>StandardOutPath</key>
  <string>${TARGET_HOME}/Library/Logs/waycompose-desktop.out.log</string>
  <key>StandardErrorPath</key>
  <string>${TARGET_HOME}/Library/Logs/waycompose-desktop.err.log</string>
</dict>
</plist>
EOF
}

render_sudoers_rule() {
  cat <<EOF
# Managed by scripts/setup-waycompose-user.sh — scoped pmset power profiles only.
Defaults:${TARGET_USER} !requiretty
${TARGET_USER} ALL=(root) NOPASSWD: /usr/bin/pmset -a lowpowermode 0, /usr/bin/pmset -a lowpowermode 1, /usr/bin/pmset -a powermode 0, /usr/bin/pmset -a powermode 1, /usr/bin/pmset -a powermode 2
EOF
}

require_macos_root() {
  if [[ "$DRY_RUN" -eq 1 ]]; then
    return 0
  fi
  if [[ "$(uname -s)" != "Darwin" ]]; then
    echo "error: this script must run on macOS (or pass --dry-run to inspect)." >&2
    exit 1
  fi
  if [[ "$(id -u)" -ne 0 ]]; then
    echo "error: root privileges required (re-run with sudo, or pass --dry-run)." >&2
    exit 1
  fi
}

do_uninstall() {
  require_macos_root
  check_no_apple_id "$TARGET_USER" "$TARGET_HOME"

  echo "Uninstalling Waycompose Sole-WM provisioning for '$TARGET_USER'..."
  if id -u "$TARGET_USER" >/dev/null 2>&1; then
    local uid
    uid=$(id -u "$TARGET_USER")
    run_cmd launchctl bootout "gui/$uid/$PLIST_LABEL" || true
  fi
  run_cmd rm -f "$PLIST_PATH"
  run_cmd rm -f "$SUDOERS_FILE"
  if [[ "$DELETE_USER" -eq 1 ]]; then
    run_cmd sysadminctl -deleteUser "$TARGET_USER"
  else
    echo "Note: macOS user '$TARGET_USER' was kept (pass --delete-user with --uninstall to remove it)."
  fi
  echo "Uninstall complete."
}

do_install() {
  require_macos_root

  echo "Provisioning offline Sole-WM macOS user '$TARGET_USER' (DE: $DE_LAUNCHER)..."
  if [[ "$DRY_RUN" -eq 1 ]]; then
    echo "[dry-run] No system files or user defaults will be modified."
  fi

  # 1. Create offline standard macOS user if absent (idempotent).
  local user_exists=0
  if [[ "$(uname -s)" == "Darwin" ]] && dscl . -read "/Users/$TARGET_USER" >/dev/null 2>&1; then
    user_exists=1
  fi

  if [[ "$user_exists" -eq 1 ]]; then
    check_no_apple_id "$TARGET_USER" "$TARGET_HOME"
    echo "User '$TARGET_USER' already exists (verified non-Apple-ID); updating configuration idempotently."
  else
    if [[ "$DRY_RUN" -eq 1 ]]; then
      echo "[dry-run] sysadminctl -addUser $TARGET_USER -fullName \"$FULL_NAME\" -home $TARGET_HOME -shell /bin/zsh -password <prompt-or-WC_USER_PASSWORD>"
    else
      local pw="${WC_USER_PASSWORD:-}"
      if [[ -z "$pw" ]]; then
        read -r -s -p "Enter local offline password for new user '$TARGET_USER': " pw
        printf '\n'
        [[ -n "$pw" ]] || { echo "error: empty password not allowed" >&2; exit 1; }
      fi
      sysadminctl -addUser "$TARGET_USER" \
        -fullName "$FULL_NAME" \
        -home "$TARGET_HOME" \
        -shell /bin/zsh \
        -password "$pw"
      unset pw
      check_no_apple_id "$TARGET_USER" "$TARGET_HOME"
    fi
  fi

  # 2. Enable Fast User Switching and Remote Login (SSH).
  run_cmd defaults write /Library/Preferences/.GlobalPreferences MultipleSessionEnabled -bool true
  run_cmd systemsetup -setremotelogin on

  # 3. Skip Setup Assistant iCloud / Siri / Diagnostics / ScreenTime prompts
  #    for TARGET_USER while keeping Touch ID enrollment available
  #    (intentionally NOT setting DidSeeTouchIDSetup = true).
  run_cmd mkdir -p "$TARGET_HOME/Library/Preferences" "$TARGET_HOME/Library/LaunchAgents" "$TARGET_HOME/Library/Logs" "$TARGET_HOME/.local/bin"
  if [[ "$DRY_RUN" -eq 0 ]]; then
    chown -R "$TARGET_USER:staff" "$TARGET_HOME/Library" "$TARGET_HOME/.local"
  else
    echo "[dry-run] chown -R $TARGET_USER:staff $TARGET_HOME/Library $TARGET_HOME/.local"
  fi

  run_as_target defaults write com.apple.SetupAssistant DidSeeCloudSetup -bool true
  run_as_target defaults write com.apple.SetupAssistant DidSeeSiriSetup -bool true
  run_as_target defaults write com.apple.SetupAssistant DidSeePrivacy -bool true
  run_as_target defaults write com.apple.SetupAssistant DidSeeScreenTime -bool true
  run_as_target defaults write com.apple.SetupAssistant DidSeeSyncSetup -bool true
  run_as_target defaults write com.apple.SetupAssistant DidSeeSyncSetup2 -bool true
  run_as_target defaults write com.apple.SetupAssistant DidSeeApplePaySetup -bool true
  run_as_target defaults write com.apple.SetupAssistant DidSeeAppearanceSetup -bool true
  run_as_target defaults write com.apple.SetupAssistant DidSeeDiagnostics -bool true
  run_as_target defaults write com.apple.SetupAssistant GestureMovieSeen -string none

  # 4. Per-user defaults ONLY for TARGET_USER: Dock, Menu Bar, Stage Manager,
  #    Hot Corners, Trackpad/Dock gestures, Symbolic Hotkeys, Fn/Globe & Siri.
  # Permanent Dock autohide
  run_as_target defaults write com.apple.dock autohide -bool true
  run_as_target defaults write com.apple.dock autohide-delay -float 1000.0
  run_as_target defaults write com.apple.dock autohide-time-modifier -float 0.0
  run_as_target defaults write com.apple.dock show-recents -bool false

  # Menu bar autohide
  run_as_target defaults write NSGlobalDomain _HIHideMenuBar -bool true

  # Stage Manager off
  run_as_target defaults write com.apple.WindowManager GloballyEnabled -bool false
  run_as_target defaults write com.apple.WindowManager EnableStandardClickToShowDesktop -bool false

  # All 4 Hot Corners off (top-left, top-right, bottom-left, bottom-right)
  for corner in tl tr bl br; do
    run_as_target defaults write com.apple.dock "wvous-${corner}-corner" -int 0
    run_as_target defaults write com.apple.dock "wvous-${corner}-modifier" -int 0
  done

  # Disable macOS 3/4/5-finger Mission Control / App Expose / Launchpad / Spaces gestures
  run_as_target defaults write com.apple.dock showMissionControlGestureEnabled -bool false
  run_as_target defaults write com.apple.dock showAppExposeGestureEnabled -bool false
  run_as_target defaults write com.apple.dock showDesktopGestureEnabled -bool false
  run_as_target defaults write com.apple.dock showLaunchpadGestureEnabled -bool false
  for domain in com.apple.AppleMultitouchTrackpad com.apple.driver.AppleBluetoothMultitouch.trackpad; do
    run_as_target defaults write "$domain" TrackpadThreeFingerHorizSwipeGesture -int 0
    run_as_target defaults write "$domain" TrackpadThreeFingerVertSwipeGesture -int 0
    run_as_target defaults write "$domain" TrackpadFourFingerHorizSwipeGesture -int 0
    run_as_target defaults write "$domain" TrackpadFourFingerVertSwipeGesture -int 0
    run_as_target defaults write "$domain" TrackpadFourFingerPinchGesture -int 0
    run_as_target defaults write "$domain" TrackpadFiveFingerPinchGesture -int 0
  done

  # Disable global macOS symbolic hotkeys:
  #   32..37   Mission Control / App Expose / Show Desktop
  #   60..65   Input source switching / Spotlight
  #   79..82   Move left/right a Space
  #   118..121 Switch to Desktop 1..4
  #   160      Launchpad
  #   175      Siri / Dictation
  local hotkey_ids=(
    32 33 34 35 36 37
    60 61 62 63 64 65
    79 80 81 82
    118 119 120 121
    160 175
  )
  for hk in "${hotkey_ids[@]}"; do
    run_as_target defaults write com.apple.symbolichotkeys AppleSymbolicHotKeys -dict-add "$hk" '<dict><key>enabled</key><false/></dict>'
  done

  # Disable Fn/Globe emoji/dictation picker and Siri
  run_as_target defaults write com.apple.HIToolbox AppleFnUsageType -int 0
  run_as_target defaults write com.apple.Siri StatusMenuVisible -bool false
  run_as_target defaults write com.apple.Siri UserHasDeclinedEnable -bool true
  run_as_target defaults write com.apple.assistant.support "Assistant Enabled" -bool false

  # 5. Install LaunchAgent plist for TARGET_USER.
  if [[ "$DRY_RUN" -eq 1 ]]; then
    echo "[dry-run] Write $PLIST_PATH:"
    render_launchagent_plist | sed 's/^/  /'
  else
    local plist_tmp
    plist_tmp=$(mktemp)
    trap 'rm -f "$plist_tmp"' RETURN
    render_launchagent_plist > "$plist_tmp"
    install -m 0644 -o "$TARGET_USER" -g staff "$plist_tmp" "$PLIST_PATH"
    rm -f "$plist_tmp"
    trap - RETURN
  fi

  # 6. Install scoped /etc/sudoers.d/waycompose-pmset (validated via visudo -cf first!).
  if [[ "$DRY_RUN" -eq 1 ]]; then
    echo "[dry-run] Validate with visudo -cf and install $SUDOERS_FILE (mode 0440):"
    render_sudoers_rule | sed 's/^/  /'
  else
    local sudoers_tmp
    sudoers_tmp=$(mktemp)
    trap 'rm -f "$sudoers_tmp"' RETURN
    render_sudoers_rule > "$sudoers_tmp"
    chmod 0440 "$sudoers_tmp"
    if ! visudo -cf "$sudoers_tmp"; then
      echo "error: visudo validation failed; refusing to install $SUDOERS_FILE" >&2
      rm -f "$sudoers_tmp"
      exit 1
    fi
    install -m 0440 -o root -g wheel "$sudoers_tmp" "$SUDOERS_FILE"
    rm -f "$sudoers_tmp"
    trap - RETURN
  fi

  echo
  echo "Provisioning complete for '$TARGET_USER'."
  echo "  LaunchAgent: $PLIST_PATH -> $DE_LAUNCHER"
  echo "  Sudoers:     $SUDOERS_FILE"
  echo
  print_escape_info "$TARGET_USER"
}

case "$ACTION" in
  install) do_install ;;
  uninstall) do_uninstall ;;
  *) echo "error: unexpected action '$ACTION'" >&2; exit 2 ;;
esac
