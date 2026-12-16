# NetFlow v5 and sFlow collector with InfluxDB and Grafana

A dead simple collector for sFlow and NetFlow because other sFlow collectors like sFlow-RT. NFO uses docker to run the collector, InfluxDB as the historian, and Grafana to visualize the data. 

It works.

## IP2Location-DB

To get IP2Locatio-Lite-DB go to [lite.ip2location](https://lite.ip2location.com/) and create a account.

Then you need to get your **Token**. You can find it [here](https://lite.ip2location.com/database-download) and under **Download Token**

Then pass that token as ```IP2LOC_TOKEN``` environment variable to the container

## Docker

Run the collector in a container with:

```
cp docker-compose.example.yaml compose.yaml
cp NetFlowInflux.env .env    # fill in the values, never commit .env
docker compose up -d
```

All environment variables are explained in [ENVIRONMENT.md](ENVIRONMENT.md).

## Python script
Install required modules with 
```
pip install -r requirements.txt
```

Then change InfluxDB variables.

### InfluxDB tags
Every point is tagged `MACHINE` (the collector host) and `ROUTER` (the
exporting router). `ROUTER` is derived per packet: from the sFlow
agent-address in the datagram header (on VyOS that is
`set system sflow agent-address <ip>`), or, for NetFlow v5 (which has no
agent field), from the UDP source address of the export packet. Set
`INFLUX_ROUTER_TAG` only as a fallback for records that carry neither.
This makes single-router queries possible, e.g.
`|> filter(fn: (r) => r.ROUTER == "192.0.2.1")`.

### INFLUXDB.py vs INFLUXDBmthrd.py
First one runs on one thread and should work when there isn't much data on the network.

Second is when there are a ton of flows that need to be collected. More flows aka more data.

## sysctl.d
Place it in /etc/sysctl.d/ and apply with ```sysctl -p```


