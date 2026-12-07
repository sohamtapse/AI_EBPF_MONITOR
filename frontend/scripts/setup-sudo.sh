#!/usr/bin/env bash
# One-time setup so the dashboard's Start/Stop buttons work without a password.
# Installs two root-owned helpers and a sudoers rule that allows ONLY those two.
#   sudo bash frontend/scripts/setup-sudo.sh           # install
#   sudo bash frontend/scripts/setup-sudo.sh --remove  # undo
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "run with sudo"; exit 1; }
USER_NAME="${SUDO_USER:?run via sudo from your normal user}"
REPO="$(cd "$(dirname "$0")/../.." && pwd)"
START=/usr/local/sbin/ebpf-monitor-start
STOP=/usr/local/sbin/ebpf-monitor-stop
RULE=/etc/sudoers.d/ebpf-monitor

if [ "${1:-}" = "--remove" ]; then
  rm -f "$START" "$STOP" "$RULE"
  echo "removed"
  exit 0
fi

cat > "$START" <<S
#!/usr/bin/env bash
set -e
cd "$REPO"
install -d -o "$USER_NAME" -g "$USER_NAME" logs
: > logs/monitor.log && chown "$USER_NAME:$USER_NAME" logs/monitor.log
export SUDO_UID=\$(id -u "$USER_NAME") SUDO_GID=\$(id -g "$USER_NAME")
exec /usr/bin/python3 -u src/monitor.py >> logs/monitor.log 2>&1
S

cat > "$STOP" <<'S'
#!/usr/bin/env bash
pkill -INT -f '^/usr/bin/python3 -u src/monitor.py' && echo stopped || { echo "not running"; exit 1; }
S

chown root:root "$START" "$STOP"
chmod 755 "$START" "$STOP"
echo "$USER_NAME ALL=(root) NOPASSWD: $START, $STOP" > "$RULE.tmp"
chmod 440 "$RULE.tmp"
visudo -cf "$RULE.tmp" >/dev/null && mv "$RULE.tmp" "$RULE"
echo "installed: $START, $STOP, $RULE"
