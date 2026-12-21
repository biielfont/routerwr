#!/bin/sh
# Install a RouterWR static binary as a service on a Linux host.
#
# Picks the right binary for the running architecture from the directory
# given with --from (default: out/ next to this script), copies it to
# /usr/sbin/routerwr, installs a systemd unit (when systemd is present)
# or an OpenRC service, and starts it.
#
# Usage:
#   sudo sh scripts/install.sh                 # from a source checkout
#   sudo sh scripts/install.sh --from dist     # from a release download
#   sudo sh scripts/install.sh --no-start
#   sudo sh scripts/install.sh --port 8080     # management UI port
#   sudo sh scripts/install.sh --uninstall
#
# The binary is fully static, so it runs on any matching Linux (glibc or
# musl systems alike); the only requirements are the kernel pieces listed
# in docs/PORTING.md (IPv4, netlink, optional iptables/bridge/8021q).
set -eu

HERE=$(cd "$(dirname "$0")" && pwd)
FROM=""
BINDIR="/usr/sbin"
CONFDIR="/etc/routerwr"
UNITDIR="/etc/systemd/system"
START=1
UNINSTALL=0
PORT=""
WEB_BIND=""

while [ $# -gt 0 ]; do
    case "$1" in
        --from) FROM=$2; shift 2 ;;
        --bindir) BINDIR=$2; shift 2 ;;
        --port) PORT=$2; shift 2 ;;
        --web-bind) WEB_BIND=$2; shift 2 ;;
        --no-start) START=0; shift ;;
        --uninstall) UNINSTALL=1; shift ;;
        -h|--help)
            sed -n '2,20p' "$0" | sed 's/^# \{0,1\}//'
            exit 0 ;;
        *) echo "unknown option: $1" >&2; exit 1 ;;
    esac
done

if [ -z "$FROM" ]; then
    if [ -d "$HERE/out" ]; then
        FROM="$HERE/out"
    elif [ -d "$HERE/../out" ]; then
        FROM="$HERE/../out"
    else
        FROM="$HERE"
    fi
fi

arch_name() {
    case "$(uname -m)" in
        x86_64|amd64) echo "routerwr-x86_64" ;;
        aarch64|arm64) echo "routerwr-arm64" ;;
        armv7l|armv6l|armhf|arm) echo "routerwr-armhf" ;;
        i386|i486|i586|i686) echo "routerwr-i686" ;;
        riscv64) echo "routerwr-riscv64" ;;
        ppc|ppc64|powerpc|powerpc64) echo "routerwr-powerpc" ;;
        mips|mips64) echo "routerwr-mips" ;;
        *) echo "" ;;
    esac
}

TARGET=$(arch_name)
[ -n "$TARGET" ] || { echo "unsupported architecture: $(uname -m)" >&2; exit 1; }

if [ "$UNINSTALL" = "1" ]; then
    if command -v systemctl >/dev/null 2>&1; then
        systemctl disable --now routerwr >/dev/null 2>&1 || true
    elif command -v rc-service >/dev/null 2>&1; then
        rc-service routerwr stop >/dev/null 2>&1 || true
        rc-update del routerwr default >/dev/null 2>&1 || true
    fi
    rm -f "$UNITDIR/routerwr.service" "$BINDIR/routerwr" /etc/init.d/routerwr
    if command -v systemctl >/dev/null 2>&1; then
        systemctl daemon-reload >/dev/null 2>&1 || true
    fi
    echo "RouterWR removed (configuration and logs in $CONFDIR and /var/log/routerwr.log are kept)"
    exit 0
fi

if [ -f "$FROM/$TARGET" ]; then
    SRC="$FROM/$TARGET"
elif [ -f "$FROM/routerwr" ]; then
    SRC="$FROM/routerwr"
elif [ -f "$FROM/$TARGET-static" ]; then
    SRC="$FROM/$TARGET-static"
else
    echo "no binary for $(uname -m) in $FROM (looked for $TARGET)" >&2
    ls -1 "$FROM" 2>/dev/null | sed 's/^/  /' >&2 || true
    exit 1
fi

mkdir -p "$CONFDIR" "$BINDIR" /var/log
install -m 0755 "$SRC" "$BINDIR/routerwr"
echo "installed $SRC -> $BINDIR/routerwr"

EXTRA=""
[ -n "$PORT" ] && EXTRA="$EXTRA --web-port $PORT"
[ -n "$WEB_BIND" ] && EXTRA="$EXTRA --web-bind $WEB_BIND"

if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
    SRC_UNIT="$HERE/routerwr.service"
    [ -f "$SRC_UNIT" ] || SRC_UNIT="$HERE/../scripts/routerwr.service"
    HAVE_UNIT=0
    if [ -f "$SRC_UNIT" ]; then
        mkdir -p "$UNITDIR"
        sed "s#^ExecStart=.*#ExecStart=$BINDIR/routerwr --service$EXTRA#" \
            "$SRC_UNIT" > "$UNITDIR/routerwr.service"
        HAVE_UNIT=1
        echo "installed $UNITDIR/routerwr.service"
    fi
    if [ "$HAVE_UNIT" = "1" ]; then
        systemctl daemon-reload || true
        if [ "$START" = "1" ]; then
            systemctl enable --now routerwr || true
            echo "RouterWR service enabled and started; management UI: http://<this-host>:${PORT:-80}/"
        else
            systemctl enable routerwr >/dev/null 2>&1 || true
        fi
    else
        echo "systemd unit template not found next to install.sh; run manually:"
        echo "  $BINDIR/routerwr --service$EXTRA &"
    fi
elif command -v rc-update >/dev/null 2>&1; then
    cat > /etc/init.d/routerwr <<EOF
#!/sbin/openrc-run
name="routerwr"
command="$BINDIR/routerwr"
command_args="--service$EXTRA"
command_background=yes
pidfile="/run/routerwr.pid"
EOF
    chmod 0755 /etc/init.d/routerwr
    rc-update add routerwr default
    if [ "$START" = "1" ]; then
        rc-service routerwr start
    fi
    echo "installed /etc/init.d/routerwr; management UI: http://<this-host>:${PORT:-80}/"
else
    echo "No systemd or OpenRC detected. Start it manually:"
    echo "  $BINDIR/routerwr --service$EXTRA &"
fi
