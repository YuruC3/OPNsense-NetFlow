#!/bin/sh

# -----------------------------
# IP2Location LITE DB9 updater
# Called by entrypoint.sh every 12h; needs $IP2LOC_TOKEN and $CHOWNPATH.
# -----------------------------

BIN_FILE="${CHOWNPATH:-/netflowParser}/IP2LOCATION-LITE-DB9.BIN"

if [ -z "$IP2LOC_TOKEN" ]; then
    echo "updateIP2Lbin: IP2LOC_TOKEN not set, nothing to do."
    exit 0
fi

echo "Downloading latest IP2Location LITE DB9..."
wget -q -O "${BIN_FILE}.tmp" \
    "https://www.ip2location.com/download/?token=${IP2LOC_TOKEN}&file=DB9LITEBIN"

if [ ! -s "${BIN_FILE}.tmp" ]; then
    echo "updateIP2Lbin: download failed or empty."
    rm -f "${BIN_FILE}.tmp"
    exit 1
fi

mv "${BIN_FILE}.tmp" "${BIN_FILE}"
echo "Update complete. BIN file ready: ${BIN_FILE}"
