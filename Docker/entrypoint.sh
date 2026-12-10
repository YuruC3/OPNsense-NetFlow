#!/bin/sh
set -e

# Default to 1600 if not provided
PUID="${PUID:-1600}"
PGID="${PGID:-1600}"
USER="${USER:-apiusr}"
GROUP="${USER:-apiusr}"
CHOWNPATH="/netflowParser"

# Create group if missing
if ! getent group "$GROUP" >/dev/null 2>&1; then
    addgroup -g "$PGID" "$GROUP"
fi

# Create user if missing
if ! id -u "$USER" >/dev/null 2>&1; then
    adduser -D -u "$PUID" -G "$GROUP" "$USER"
fi

# Download IP2Location database (optional; country lookups stay off without it).
# Note: ip2location.com now serves a ZIP bundle (LICENSE/README + the .BIN)
# instead of a raw BIN — detect the PK zip magic and extract, or the zip gets
# saved under a .BIN name and the reader silently disables country lookups.
# Quota: the free endpoint allows 5 downloads per 24h per token per file and
# answers quota exhaustion with HTTP 200 + a ~56-byte text rejection, so the
# payload is size-checked before replacing $BIN, and a fresh $BIN is kept
# (LITE data is only re-released monthly).
MIN_BIN_SIZE=10000000
if [ -n "$IP2LOC_TOKEN" ]; then
    BIN="$CHOWNPATH/IP2LOCATION-LITE-DB11.BIN"
    bin_size=$(wc -c "$BIN" 2>/dev/null | awk '{print $1}')
    if [ "${bin_size:-0}" -ge "$MIN_BIN_SIZE" ] \
       && find "$BIN" -mmin -43200 2>/dev/null | grep -q .; then
        echo "[entrypoint] IP2Location BIN is <30d old; keeping it, no download"
    elif wget -q -O "$BIN.dl" \
        "https://www.ip2location.com/download/?token=${IP2LOC_TOKEN}&file=DB11LITEBIN" \
        && [ -s "$BIN.dl" ]; then
        if [ "$(head -c 2 "$BIN.dl")" = "PK" ]; then
            unzip -p "$BIN.dl" "*.BIN" > "$BIN.tmp" 2>/dev/null
        else
            cp "$BIN.dl" "$BIN.tmp"
        fi
        if [ "$(wc -c < "$BIN.tmp" 2>/dev/null || echo 0)" -ge "$MIN_BIN_SIZE" ]; then
            mv "$BIN.tmp" "$BIN"
        else
            echo "[entrypoint] IP2Location download too small (quota or error page); keeping existing BIN"
        fi
    else
        echo "[entrypoint] IP2Location download failed; continuing without it"
    fi
    rm -f "$BIN.dl" "$BIN.tmp"
fi

# Fix permissions
chown -R "$PUID:$PGID" "$CHOWNPATH"

# Periodic DB updater
(
while true; do
    sleep 12h
    su-exec "$PUID:$PGID" /bin/sh "$CHOWNPATH/updateIP2Lbin.sh" || true
done
) &

# Drop privileges & run command
exec su-exec "$PUID:$PGID" "$@"
