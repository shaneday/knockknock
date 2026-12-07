#!/bin/bash
set -euo pipefail
export LC_ALL=C

work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
if ufw status > "$work/rules" 2>/dev/null && grep -qx 'Status: active' "$work/rules"; then
    : > "$work/ipset"
else
    if grep -qx 'Status: active' "$work/rules"; then
        echo 'UFW status could not be read.' >&2
        exit 1
    fi
    : > "$work/rules"
    if ! ipset save knockknock_ssh > "$work/ipset" 2>/dev/null; then
        echo 'Neither active UFW nor knockknock_ssh ipset could be read.' >&2
        exit 1
    fi
fi
journalctl -u ssh.service -u sshd.service --since '30 days ago' --no-pager -o cat > "$work/logins"

awk '
    FILENAME == ARGV[1] {
        if ($1 == "Accepted" && $3 == "for" && $5 == "from" && $7 == "port" &&
            $4 ~ /^[a-zA-Z0-9_.@-]+$/ && $6 ~ /^[0-9a-fA-F:.]+$/ && !seen[$6, $4]++)
            users[$6] = users[$6] (users[$6] ? "," : "") $4
        next
    }
    FILENAME == ARGV[2] {
        if (NF < 6 || $(NF-2) != "#" || $(NF-1) != "knockknock" || length($NF) != 8 ||
            $NF !~ /^[0-9]+$/ || $1 !~ /^[0-9]+(\/tcp)?$/)
            next
        action = ($2 == "(v6)" ? $3 : $2)
        direction = ($2 == "(v6)" ? $4 : $3)
        ip = $(NF-3)
        if (action == "ALLOW" && (direction == "IN" || direction == ip) &&
            ip ~ /^[0-9a-fA-F:.]+$/)
            print $NF, ip, (users[ip] ? users[ip] : "-")
        next
    }
    $1 == "add" && $2 == "knockknock_ssh" && $3 ~ /^[0-9.]+$/ {
        print "-", $3, (users[$3] ? users[$3] : "-")
    }
' "$work/logins" "$work/rules" "$work/ipset" | sort -r
