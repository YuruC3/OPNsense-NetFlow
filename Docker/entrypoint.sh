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
if [ -n "$IP2LOC_TOKEN" ]; then
    BIN="$CHOWNPATH/IP2LOCATION-LITE-DB11.BIN"
    if wget -q -O "$BIN.dl" \
        "https://www.ip2location.com/download/?token=${IP2LOC_TOKEN}&file=DB11LITEBIN" \
        && [ -s "$BIN.dl" ]; then
        if [ "$(head -c 2 "$BIN.dl")" = "PK" ]; then
            unzip -p "$BIN.dl" "*.BIN" > "$BIN.tmp" 2>/dev/null
        else
            cp "$BIN.dl" "$BIN.tmp"
        fi
        if [ -s "$BIN.tmp" ]; then
            mv "$BIN.tmp" "$BIN"
        else
            echo "[entrypoint] IP2Location download produced no usable BIN; continuing without it"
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
