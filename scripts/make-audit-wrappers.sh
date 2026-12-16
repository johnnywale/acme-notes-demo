#!/bin/sh
# Generate PATH wrappers that log every tool invocation to /tmp/tool-audit.log
# before exec'ing the real binary. Mount the resulting directory into a scanner
# container and prepend it to PATH to audit which tools an agent actually uses.
#
# Usage: scripts/make-audit-wrappers.sh [output-dir]
set -eu
OUT="${1:-/tmp/adw-local-test/audit-bin}"
mkdir -p "$OUT"
TOOLS="curl wget nmap nuclei httpx subfinder katana ffuf dalfox sqlmap jq git dig nslookup nc ping openssl python3 ssh-audit hydra john node playwright playwright-cli bbot chromium host"
for t in $TOOLS; do
  cat > "$OUT/$t" <<'EOF'
#!/bin/sh
echo "$(date -u +%FT%TZ) uid=$(id -u) tool=$(basename "$0") args=$*" >> /tmp/tool-audit.log 2>/dev/null
exec env PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin "$(basename "$0")" "$@"
EOF
  chmod 755 "$OUT/$t"
done
echo "wrappers written to $OUT"
