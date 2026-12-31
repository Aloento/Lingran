#!/bin/sh
# Tsubasa-Sharp ServerHost service helper for Linux (systemd) and macOS (launchd).
# Bundled with the portable release archive. It writes a service definition that runs
# the archived server executable and explicit configuration in place; the archive
# directory must keep the same absolute path while the service is installed.
set -eu

PROGNAME="tsubasa-server-service"
DEFAULT_LINUX_NAME="tsubasa-sharp-server"
DEFAULT_MACOS_LABEL="to.aloen.tsubasasharp.server"
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
BUNDLE_DIR=$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)

usage() {
    cat <<EOF
Usage:
  $PROGNAME install --config <file> [--name <name>] [--user <user>] [--group <group>] [--dry-run]
  $PROGNAME uninstall [--name <name>]
  $PROGNAME status [--name <name>]

Options:
  --config <file>   Absolute path to the ServerHost JSON configuration (install only).
  --name <name>     systemd unit/macOS launchd label. Defaults: $DEFAULT_LINUX_NAME (Linux),
                    $DEFAULT_MACOS_LABEL (macOS).
  --user <user>     Run the service as this user. Default: root.
  --group <group>   Run the service as this group (Linux/systemd only). Default: root.
  --platform <linux|macos>
                    Override OS detection; intended for --dry-run rendering on another host.
  --dry-run         Print the rendered systemd unit or launchd plist and exit (install only).
  -h, --help        Show this help.

The generated definition references this extracted archive in place ($BUNDLE_DIR) and the
explicit configuration path. No users, groups, configuration, certificates or tokens are created.
EOF
}

die() {
    printf '%s: error: %s\n' "$PROGNAME" "$*" >&2
    exit 1
}

validate_name() {
    case "$1" in
        ''|*[!A-Za-z0-9._-]*) die "invalid service name or label: $1" ;;
    esac
    case "$1" in
        [!A-Za-z0-9]*) die "service name or label must start with a letter or digit: $1" ;;
    esac
}

validate_account() {
    case "$1" in
        ''|*[!A-Za-z0-9._-]*) die "invalid user or group name: $1" ;;
    esac
    case "$1" in
        [!A-Za-z0-9_]*) die "user or group name must start with a letter, digit or underscore: $1" ;;
    esac
}

validate_value() {
    _v_label=$1
    _v_value=$2
    _v_platform=$3
    case "$_v_value" in
        /*) ;;
        *) die "$_v_label must be an absolute path: $_v_value" ;;
    esac
    case "$_v_value" in
        *'
'*) die "$_v_label must not contain a newline" ;;
    esac
    case "$_v_value" in
        *'|'*|*'&'*|*'\\'*) die "$_v_label contains characters not supported by the service template: $_v_value" ;;
    esac
    if [ "$_v_platform" = "linux" ]; then
        case "$_v_value" in
            *'%'*|*'"'*) die "$_v_label contains characters not supported by the systemd template: $_v_value" ;;
        esac
    else
        case "$_v_value" in
            *'<'*|*'>'*|*'"'*|*"'"*) die "$_v_label contains characters not supported by the launchd plist template: $_v_value" ;;
        esac
    fi
}

ACTION=${1:-}
if [ -z "$ACTION" ]; then usage >&2; exit 2; fi
shift
case "$ACTION" in
    install|uninstall|status) ;;
    -h|--help) usage; exit 0 ;;
    *) die "unknown action: $ACTION (expected install, uninstall or status)" ;;
esac

CONFIG=""
NAME=""
USER_NAME="root"
GROUP_NAME="root"
PLATFORM=""
DRY_RUN=0

while [ "$#" -gt 0 ]; do
    case "$1" in
        --config)
            [ "$#" -ge 2 ] || die "--config requires a value"
            CONFIG=$2; shift 2 ;;
        --name)
            [ "$#" -ge 2 ] || die "--name requires a value"
            NAME=$2; shift 2 ;;
        --user)
            [ "$#" -ge 2 ] || die "--user requires a value"
            USER_NAME=$2; shift 2 ;;
        --group)
            [ "$#" -ge 2 ] || die "--group requires a value"
            GROUP_NAME=$2; shift 2 ;;
        --platform)
            [ "$#" -ge 2 ] || die "--platform requires a value"
            PLATFORM=$2; shift 2 ;;
        --dry-run)
            DRY_RUN=1; shift ;;
        -h|--help)
            usage; exit 0 ;;
        *)
            die "unknown option: $1" ;;
    esac
done

if [ -z "$PLATFORM" ]; then
    case "$(uname -s 2>/dev/null || true)" in
        Linux) PLATFORM=linux ;;
        Darwin) PLATFORM=macos ;;
        *) die "unsupported operating system: this helper installs services on Linux (systemd) or macOS (launchd) only" ;;
    esac
fi
case "$PLATFORM" in
    linux|macos) ;;
    *) die "--platform must be linux or macos" ;;
esac
if [ -z "$NAME" ]; then
    if [ "$PLATFORM" = "linux" ]; then NAME=$DEFAULT_LINUX_NAME; else NAME=$DEFAULT_MACOS_LABEL; fi
fi
validate_name "$NAME"
validate_account "$USER_NAME"
if [ "$PLATFORM" = "linux" ]; then
    validate_account "$GROUP_NAME"
elif [ "$GROUP_NAME" != "root" ]; then
    die "--group is supported only on Linux/systemd"
fi
if [ "$DRY_RUN" -eq 1 ] && [ "$ACTION" != "install" ]; then
    die "--dry-run is supported only with install"
fi
if [ "$ACTION" != "install" ] && [ -n "$CONFIG" ]; then
    die "--config is valid only with install"
fi

render_linux() {
    sed -e "s|@SERVICE_NAME@|$NAME|g" \
        -e "s|@SERVICE_USER@|$USER_NAME|g" \
        -e "s|@SERVICE_GROUP@|$GROUP_NAME|g" \
        -e "s|@WORKING_DIR@|$BUNDLE_DIR|g" \
        -e "s|@SERVER_BIN@|$SERVER_BIN|g" \
        -e "s|@CONFIG_FILE@|$CONFIG|g" \
        "$SCRIPT_DIR/tsubasa-sharp-server.service.in"
}

render_macos() {
    sed -e "s|@LABEL@|$NAME|g" \
        -e "s|@SERVICE_USER@|$USER_NAME|g" \
        -e "s|@WORKING_DIR@|$BUNDLE_DIR|g" \
        -e "s|@SERVER_BIN@|$SERVER_BIN|g" \
        -e "s|@CONFIG_FILE@|$CONFIG|g" \
        -e "s|@LOG_OUT@|/var/log/$NAME.out.log|g" \
        -e "s|@LOG_ERR@|/var/log/$NAME.err.log|g" \
        "$SCRIPT_DIR/to.aloen.tsubasasharp.server.plist.in"
}

if [ "$ACTION" = "install" ]; then
    [ -n "$CONFIG" ] || die "install requires --config <file>"
    validate_value "configuration path" "$CONFIG" "$PLATFORM"
    validate_value "bundle directory" "$BUNDLE_DIR" "$PLATFORM"
    SERVER_BIN="$BUNDLE_DIR/server/TsubasaSharp.ServerHost"
    [ -f "$SERVER_BIN" ] || die "server executable not found in bundle: $SERVER_BIN"
    [ -f "$CONFIG" ] || die "configuration file not found: $CONFIG"
    if [ "$PLATFORM" = "linux" ]; then
        TEMPLATE="$SCRIPT_DIR/tsubasa-sharp-server.service.in"
    else
        TEMPLATE="$SCRIPT_DIR/to.aloen.tsubasasharp.server.plist.in"
    fi
    [ -f "$TEMPLATE" ] || die "service template not found: $TEMPLATE"
    if [ "$DRY_RUN" -eq 1 ]; then
        if [ "$PLATFORM" = "linux" ]; then render_linux; else render_macos; fi
        exit 0
    fi
    [ "$(id -u)" -eq 0 ] || die "install requires root; re-run with sudo (or use --dry-run)"
    if [ "$PLATFORM" = "linux" ]; then
        command -v systemctl >/dev/null 2>&1 || die "systemctl not found; systemd is required on Linux"
        [ -d /run/systemd/system ] || die "systemd is not the active service manager on this host"
        UNIT="/etc/systemd/system/$NAME.service"
        TMP=$(mktemp "${UNIT}.XXXXXX") || die "could not create a temporary unit file"
        trap 'rm -f "$TMP"' 0 1 2 15
        render_linux > "$TMP"
        chmod 0644 "$TMP"
        mv -f "$TMP" "$UNIT"
        trap - 0 1 2 15
        systemctl daemon-reload
        systemctl enable --now "$NAME.service"
        printf 'Installed and started systemd unit %s\n' "$UNIT"
        systemctl --no-pager --full status "$NAME.service" || true
    else
        command -v launchctl >/dev/null 2>&1 || die "launchctl not found; macOS is required"
        PLIST="/Library/LaunchDaemons/$NAME.plist"
        TMP=$(mktemp "${PLIST}.XXXXXX") || die "could not create a temporary plist file"
        trap 'rm -f "$TMP"' 0 1 2 15
        render_macos > "$TMP"
        chown root:wheel "$TMP"
        chmod 0644 "$TMP"
        mv -f "$TMP" "$PLIST"
        trap - 0 1 2 15
        launchctl bootout "system/$NAME" >/dev/null 2>&1 || true
        launchctl bootstrap system "$PLIST"
        launchctl enable "system/$NAME" >/dev/null 2>&1 || true
        printf 'Installed and loaded launchd job %s\n' "$PLIST"
        launchctl print "system/$NAME" || true
    fi
    exit 0
fi

if [ "$ACTION" = "uninstall" ]; then
    [ "$(id -u)" -eq 0 ] || die "uninstall requires root; re-run with sudo"
    if [ "$PLATFORM" = "linux" ]; then
        command -v systemctl >/dev/null 2>&1 || die "systemctl not found; systemd is required on Linux"
        UNIT="/etc/systemd/system/$NAME.service"
        systemctl disable --now "$NAME.service" >/dev/null 2>&1 || true
        if [ -f "$UNIT" ]; then rm -f "$UNIT"; printf 'Removed systemd unit %s\n' "$UNIT"; else printf 'systemd unit %s is not installed\n' "$UNIT"; fi
        systemctl daemon-reload
    else
        command -v launchctl >/dev/null 2>&1 || die "launchctl not found; macOS is required"
        PLIST="/Library/LaunchDaemons/$NAME.plist"
        launchctl bootout "system/$NAME" >/dev/null 2>&1 || true
        if [ -f "$PLIST" ]; then rm -f "$PLIST"; printf 'Removed launchd job %s\n' "$PLIST"; else printf 'launchd job %s is not installed\n' "$PLIST"; fi
    fi
    exit 0
fi

if [ "$PLATFORM" = "linux" ]; then
    command -v systemctl >/dev/null 2>&1 || die "systemctl not found; systemd is required on Linux"
    systemctl --no-pager --full status "$NAME.service"
else
    command -v launchctl >/dev/null 2>&1 || die "launchctl not found; macOS is required"
    launchctl print "system/$NAME"
fi
