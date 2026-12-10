#!/bin/sh

# -----------------------------
# IP2Location LITE DB11 updater
# Called by entrypoint.sh every 12h; needs $IP2LOC_TOKEN and $CHOWNPATH.
# -----------------------------

BIN_FILE="${CHOWNPATH:-/netflowParser}/IP2LOCATION-LITE-DB11.BIN"

if [ -z "$IP2LOC_TOKEN" ]; then
    echo "updateIP2Lbin: IP2LOC_TOKEN not set, nothing to do."
    exit 0
fi

echo "Downloading latest IP2Location LITE DB11..."
wget -q -O "${BIN_FILE}.dl" \
    "https://www.ip2location.com/download/?token=${IP2LOC_TOKEN}&file=DB11LITEBIN"

if [ ! -s "${BIN_FILE}.dl" ]; then
    echo "updateIP2Lbin: download failed or empty."
    rm -f "${BIN_FILE}.dl"
    exit 1
fi

# ip2location.com now serves the LITE database as a ZIP bundle; extract the BIN.
if [ "$(head -c 2 "${BIN_FILE}.dl")" = "PK" ]; then
    unzip -p "${BIN_FILE}.dl" "*.BIN" > "${BIN_FILE}.tmp" 2>/dev/null
else
    cp "${BIN_FILE}.dl" "${BIN_FILE}.tmp"
fi
rm -f "${BIN_FILE}.dl"

if [ ! -s "${BIN_FILE}.tmp" ]; then
    echo "updateIP2Lbin: no usable BIN in download."
    rm -f "${BIN_FILE}.tmp"
    exit 1
fi

mv "${BIN_FILE}.tmp" "${BIN_FILE}"
echo "Update complete. BIN file ready: ${BIN_FILE}"
