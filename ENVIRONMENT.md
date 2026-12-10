# Environment variables

Set them in `.env` (copy `NetFlowInflux.env` as a starting template) and let
`docker-compose.example.yaml` pull them in via `env_file`. The container's
entrypoint and `INFLUXDB.py` read nothing else.

## InfluxDB destination (required)

| Variable | What it does |
|---|---|
| `INFLUX_URL` | InfluxDB v2 base URL, e.g. `https://influx.example:8086` |
| `INFLUX_TOKEN` | API token with write access to the bucket |
| `INFLUX_ORG` | InfluxDB organization |
| `INFLUX_BUCKET` | Target bucket, e.g. `NFO` |
| `INFLUX_MEASUREMENT` | Measurement name (default `OPNsense-NetFlow-Parser`) |

Legacy short aliases (`token`, `bucket`, `org`, `url`, `measurement`) are still
accepted.

## Point tags

| Variable | What it does |
|---|---|
| `INFLUX_MACHINE_TAG` | `MACHINE` tag = the collector host (default: hostname) |
| `INFLUX_ROUTER_TAG` | `ROUTER` tag fallback **only**. Normally `ROUTER` is derived per packet from the sFlow agent-address (VyOS: `set system sflow agent-address <ip>`) or the UDP source IP of a NetFlow v5 export. Leave empty for per-router filtering. |

## Listeners

| Variable | Default | What it does |
|---|---|---|
| `NETFLOW_PORT` | `2055` | UDP port for NetFlow v5; set to `off`/`none` to disable |
| `SFLOW_PORT` | `6343` | UDP port for sFlow v5; set to `off`/`none` to disable |
| `BIND_IP` | `0.0.0.0` | Address to bind both listeners to |

## IP2Location country lookups (optional)

| Variable | What it does |
|---|---|
| `IP2LOC_TOKEN` | Download token from <https://lite.ip2location.com/database-download>. Enables the entrypoint + 12h updater to fetch the LITE DB11 database. Free tier: 5 downloads/24h — the scripts guard against quota rejections and keep a <30d-old BIN. |
| `USE_IP2LOC` | `1` enables the per-flow `dstCntr`/`srcCntr` country fields in the Python collector. Without it (or without a BIN) the collector runs, country fields stay empty. |
| `IP2LOC_DB` | Path/name of the BIN inside the container (default `/netflowParser/IP2LOCATION-LITE-DB11.BIN`). Usually leave alone. |

## Runtime / misc

| Variable | Default | What it does |
|---|---|---|
| `PUID` / `PGID` | `1600` | User/group id the entrypoint creates and drops privileges to |
| `RECORD_STAT_EVERY` | `1000` | Log a stats line every N received records |
| `INFLX_SEPARATE_POINTS` | `0` | Seconds to sleep between point writes (legacy; points now get unique arrival timestamps, leave at 0) |

## Example `.env`

```sh
INFLUX_URL="https://influx.example:8086"
INFLUX_TOKEN="***"
INFLUX_ORG="home"
INFLUX_BUCKET="NFO"
INFLUX_MEASUREMENT="OPNsense-NetFlow-Parser"
USE_IP2LOC="1"
IP2LOC_TOKEN="***"
```
