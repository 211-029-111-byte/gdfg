#!/usr/bin/env bash
# One-time tuning of a small Linux VPS (e.g. Google Cloud e2-medium) for alivecheck.
#   sudo ./setup-vps.sh        then log out and log back in
# Safe to run more than once. Undo: delete the 90-alivecheck.conf files it creates.
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
  echo "Please run with sudo:  sudo ./setup-vps.sh"
  exit 1
fi

conf=/etc/sysctl.d/90-alivecheck.conf
echo "== network settings -> $conf"
cat > "$conf" <<'EOF'
# alivecheck: reuse sockets in TIME_WAIT for new outgoing connections
net.ipv4.tcp_tw_reuse = 1
net.ipv4.tcp_fin_timeout = 15
# room for bursts of incoming replies
net.core.netdev_max_backlog = 16384
# system-wide open-file limits
fs.file-max = 2097152
fs.nr_open = 2097152
EOF

if [ -e /proc/sys/net/netfilter/nf_conntrack_max ]; then
  # Connection tracking is only loaded when a firewall (ufw, Docker, ...) uses
  # it. When its table is full the kernel silently drops new connections,
  # which would make live sites look dead.
  echo "== connection tracking is active: enlarging its table"
  cat >> "$conf" <<'EOF'
net.netfilter.nf_conntrack_max = 1048576
net.netfilter.nf_conntrack_tcp_timeout_syn_sent = 30
net.netfilter.nf_conntrack_tcp_timeout_time_wait = 30
net.netfilter.nf_conntrack_tcp_timeout_fin_wait = 30
net.netfilter.nf_conntrack_tcp_timeout_close_wait = 30
net.netfilter.nf_conntrack_udp_timeout = 15
EOF
  echo 262144 > /sys/module/nf_conntrack/parameters/hashsize 2>/dev/null || true
fi
sysctl -q -p "$conf"

limits=/etc/security/limits.d/90-alivecheck.conf
echo "== open-files limit -> $limits"
cat > "$limits" <<'EOF'
*    soft nofile 1048576
*    hard nofile 1048576
root soft nofile 1048576
root hard nofile 1048576
EOF

echo
echo "Done. Log out and log back in, then check:  ulimit -Hn   (should print 1048576)"
if ! command -v tmux >/dev/null 2>&1; then
  echo "Tip: install tmux so the check keeps running when you close SSH:  sudo apt-get install -y tmux"
fi
