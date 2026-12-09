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

# Download IP2Location database (optional; country lookups stay off without it)
if [ -n "$IP2LOC_TOKEN" ]; then
    wget -q -O "$CHOWNPATH/IP2LOCATION-LITE-DB9.BIN.tmp" \
        "https://www.ip2location.com/download/?token=${IP2LOC_TOKEN}&file=DB9LITEBIN" \
        && [ -s "$CHOWNPATH/IP2LOCATION-LITE-DB9.BIN.tmp" ] \
        && mv "$CHOWNPATH/IP2LOCATION-LITE-DB9.BIN.tmp" "$CHOWNPATH/IP2LOCATION-LITE-DB9.BIN" \
        || { echo "[entrypoint] IP2Location download failed; continuing without it"; rm -f "$CHOWNPATH/IP2LOCATION-LITE-DB9.BIN.tmp"; }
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
