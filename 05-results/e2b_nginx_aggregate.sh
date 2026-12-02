#!/usr/bin/env bash
# E2b: per-second request counts per connector and per client from the backend's nginx access log.
# Run ON the backend (SR-TARGET-WEB); it only reads the log files.
#
# Usage:
#   sudo bash e2b_nginx_aggregate.sh FROM_UTC TO_UTC OUT.csv [LOG ...]
#   FROM_UTC / TO_UTC: 2026-12-05T18:30:00 (UTC, inclusive / exclusive)
#   LOG defaults to /var/log/nginx/access.log.1 and /var/log/nginx/access.log (.gz files are read with zcat)
#
# Expects the default "combined" log format: $remote_addr ... [$time_local] "$request" $status ...
# with time_local in UTC (+0000), which is how the testbed backend logs. A line with another offset
# stops the script (exit 3) instead of mis-binning it.
#
# Output CSV (header line): second_utc,source_ip,client_tag,status,count
#   source_ip   the connector that forwarded the request (each connector reaches the backend from
#               its own private address: C1 = 10.0.1.121, C2 = 10.0.1.122)
#   client_tag  value of the client=... query parameter (run_hey_stepped.py --client-tag), "-" if none
# The output file is never overwritten.
set -euo pipefail
[ $# -ge 3 ] || { sed -n '2,17p' "$0"; exit 2; }
FROM=$1; TO=$2; OUT=$3; shift 3
case $FROM$TO in *[!0-9T:-]*) echo "[!] times must look like 2026-12-05T18:30:00 (UTC)" >&2; exit 2;; esac
[ -e "$OUT" ] && { echo "[!] $OUT exists; nothing was overwritten" >&2; exit 2; }
if [ $# -eq 0 ]; then
  set --
  for f in /var/log/nginx/access.log.1 /var/log/nginx/access.log; do [ -r "$f" ] && set -- "$@" "$f"; done
fi
[ $# -gt 0 ] || { echo "[!] no readable log file" >&2; exit 2; }
set -o noclobber
{
  for f in "$@"; do case $f in *.gz) zcat -- "$f";; *) cat -- "$f";; esac; done
} | awk -v from="$FROM" -v to="$TO" '
BEGIN {
  split("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec", m, " ")
  for (i = 1; i <= 12; i++) mon[m[i]] = sprintf("%02d", i)
}
{
  # $4 = [12/Nov/2026:18:07:00   $5 = +0000]
  t = substr($4, 2)
  if (length(t) < 20) next
  if ($5 != "+0000]") { print "[!] non-UTC log line: " $0 > "/dev/stderr"; bad = 1; exit 3 }
  ts = substr(t, 8, 4) "-" mon[substr(t, 4, 3)] "-" substr(t, 1, 2) "T" substr(t, 13, 8)
  if (ts < from || ts >= to) next
  tag = "-"
  if (match($7, /[?&]client=[A-Za-z0-9._-]+/)) {
    tag = substr($7, RSTART, RLENGTH); sub(/^[?&]client=/, "", tag)
  }
  n[ts "," $1 "," tag "," $9]++
}
END {
  if (bad) exit 3
  print "second_utc,source_ip,client_tag,status,count"
  for (k in n) print k "," n[k]
}' | { IFS= read -r header; echo "$header"; sort; } > "$OUT"
echo "[+] $(($(wc -l < "$OUT") - 1)) rows -> $OUT"
