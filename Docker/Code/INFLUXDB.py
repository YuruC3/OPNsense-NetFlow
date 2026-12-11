#!/usr/bin/env python3
"""
NetFlow v5 + sFlow v5 collector -> InfluxDB writer.

Listens for:
  - NetFlow v5 export packets on NETFLOW_PORT (default 2055/udp)
  - sFlow v5 datagrams        on SFLOW_PORT  (default 6343/udp)
(VyOS sends sFlow; OPNsense/softflowd legacy setups send NetFlow v5.
Both are decoded and written to the same measurement/fields, so existing
Grafana dashboards keep working; sFlow adds sampleRate/frameLen/
inptName/outptName fields.)

Environment (see NetFlowInflux.env):
  INFLUX_TOKEN, INFLUX_BUCKET, INFLUX_ORG, INFLUX_URL, INFLUX_MEASUREMENT
      (legacy short names token/bucket/org/url/measurement also accepted)
  INFLUX_MACHINE_TAG                      (default: hostname)
  INFLUX_ROUTER_TAG                       fallback ONLY. The ROUTER tag is
      normally derived per datagram: sFlow agent-address from the packet
      header (VyOS: "set system sflow agent-address ..."), or the UDP
      source IP of a NetFlow v5 export (v5 carries no agent field).
  NETFLOW_PORT / SFLOW_PORT               (set one to "off" to disable)
  INFLX_SEPARATE_POINTS                   seconds to sleep between writes
  USE_IP2LOC                              "1" enables country lookups
"""

import functools
import ipaddress
import os
import select
import socket
import sys
import time

import influxdb_client
from influxdb_client import Point, WritePrecision
from influxdb_client.client.write_api import SYNCHRONOUS

import netflow_v5
import sflow
from proto import manWhatTheProto

try:
    import IP2Loc
except ImportError:  # pragma: no cover
    IP2Loc = None


def _env(*names, default=None):
    for n in names:
        v = os.getenv(n)
        if v not in (None, ""):
            return v
    return default


# ---- config ---------------------------------------------------------------
TOKEN = _env("INFLUX_TOKEN", "token", default="NotPresent")
BUCKET = _env("INFLUX_BUCKET", "bucket", default="NotPresent")
ORG = _env("INFLUX_ORG", "org", default="NotPresent")
URL = _env("INFLUX_URL", "url", default="NotPresent")
MEASUREMENT = _env("INFLUX_MEASUREMENT", "measurement",
                   default="OPNsense-NetFlow-Parser")
MACHINE_TAG = _env("INFLUX_MACHINE_TAG", "MACHINE_TAG",
                   default=socket.gethostname())
ROUTER_TAG = _env("INFLUX_ROUTER_TAG", "ROUTER_TAG",
                  default=socket.gethostname())
INFLX_SEPARATE_POINTS = float(_env("INFLX_SEPARATE_POINTS", default="0"))
USE_IP2LOC = _env("USE_IP2LOC", default="0") == "1"
NETFLOW_PORT = _env("NETFLOW_PORT", "WHAT_THE_NETFLOW_PORT", default="2055")
SFLOW_PORT = _env("SFLOW_PORT", default="6343")
BIND_IP = _env("BIND_IP", "WHAT_THE_NETFLOW_IP", default="0.0.0.0")

RECORD_STAT_EVERY = int(_env("RECORD_STAT_EVERY", default="1000"))


# ---- country lookups ------------------------------------------------------
def country_of(ip_str):
    if not USE_IP2LOC or IP2Loc is None or not ip_str:
        return ""
    try:
        if ipaddress.ip_address(ip_str).is_private:
            return ""
    except ValueError:
        return ""
    try:
        return IP2Loc.ermWhatTheCountry(ip_str) or ""
    except Exception:
        return ""


# ---- record normalisation -------------------------------------------------
def netflow_v5_to_canonical(flow, header):
    """NetFlow v5 record dict -> canonical pipeline record."""
    return {
        "srcAddr": str(ipaddress.IPv4Address(flow["IPV4_SRC_ADDR"])),
        "dstAddr": str(ipaddress.IPv4Address(flow["IPV4_DST_ADDR"])),
        "nextHop": str(ipaddress.IPv4Address(flow["NEXT_HOP"])),
        "inptInt": flow["INPUT"],
        "outptInt": flow["OUTPUT"],
        "inPackt": flow["IN_PACKETS"],
        "outPakt": flow["IN_OCTETS"],
        "frstSwtchd": flow["FIRST_SWITCHED"],
        "lstSwtchd": flow["LAST_SWITCHED"],
        "srcPort": flow["SRC_PORT"],
        "dstPort": flow["DST_PORT"],
        "tcpFlags": flow["TCP_FLAGS"],
        "protoNum": flow["PROTO"],
        "tos": flow["TOS"],
        "srcAS": flow["SRC_AS"],
        "dstAS": flow["DST_AS"],
        "srcMask": flow["SRC_MASK"],
        "dstMask": flow["DST_MASK"],
        "sampleRate": header.get("sampling_interval", 0),
        "source": "netflow_v5",
    }


# sflow.parse_datagram() flow dicts already use the canonical names.
def sflow_to_canonical(flow):
    rec = dict(flow)
    rec["source"] = "sflow"
    return rec


# ---- address classification -----------------------------------------------
# *_Type fields classify each address so internal-only traffic is directly
# filterable (r.dstAddrType == "RFC1918"). Note ipaddress.is_private also
# covers loopback, link-local, 0.0.0.0 and TEST-NET ranges, so those are
# checked explicitly first and "RFC1918" means the three RFC1918 nets only.
_RFC1918_NETS = (ipaddress.ip_network("10.0.0.0/8"),
                 ipaddress.ip_network("172.16.0.0/12"),
                 ipaddress.ip_network("192.168.0.0/16"))
ULA_V6_NET = ipaddress.ip_network("fc00::/7")


def _ip4_classifier(ip):
    """Classify a parsed IPv4Address. Never raises, never exits."""
    if ip.is_multicast:
        return "Multicast"
    if ip.is_unspecified:
        return "Unspecified"      # 0.0.0.0: nextHop of directly-connected v5 flows
    if ip.is_loopback:
        return "Loopback"
    if ip.is_link_local:
        return "LinkLocal"
    if any(ip in net for net in _RFC1918_NETS):
        return "RFC1918"
    if ip.is_global:
        return "Global"
    return "Reserved"             # TEST-NETs, benchmarking, 240/4, ...


def _ip6_classifier(ip):
    """Classify a parsed IPv6Address. is_private is replaced by the
    explicit buckets (ULA/LinkLocal/...) because it swallows them all."""
    if ip.is_multicast:
        return "Multicast"
    if ip.is_unspecified:
        return "Unspecified"      # ::
    if ip.is_loopback:
        return "Loopback"         # ::1
    if ip.is_link_local:
        return "LinkLocal"        # fe80::/10
    if ip.ipv4_mapped is not None:
        return "IPv4Mapped"       # ::ffff:a.b.c.d
    if ip.sixtofour is not None:
        return "6to4"             # 2002::/16
    if ip in ULA_V6_NET:
        return "ULA"              # fc00::/7 (v6 counterpart of RFC1918)
    if ip.is_global:
        return "Global"
    return "Reserved"


def _ip_classifier_uncached(input_ip):
    """IP string -> class label; parses once and dispatches by version.
    Empty/missing/unparseable addresses (sFlow switch records) -> "NA"."""
    try:
        ip = ipaddress.ip_address(input_ip)
    except ValueError:
        return "NA"
    return _ip6_classifier(ip) if ip.version == 6 else _ip4_classifier(ip)


# Real traffic reuses addresses heavily (hot src/dst talkers), so the
# ~5 us/call parse is cached; lru_cache is C-implemented, hits cost
# ~0.1 us. 65536 entries bound memory to a few MB worst case.
_ip_classifier = functools.lru_cache(maxsize=65536)(_ip_classifier_uncached)


# ---- InfluxDB point building ----------------------------------------------
_POINT_SEQ_NS = 0


def _next_point_ts_ns():
    """Strictly increasing arrival timestamp (ns). time_ns() can repeat
    inside one busy datagram, so clamp to prev+1."""
    global _POINT_SEQ_NS
    now = time.time_ns()
    _POINT_SEQ_NS = max(now, _POINT_SEQ_NS + 1)
    return _POINT_SEQ_NS


def record_to_point_data(rec):
    """Canonical record -> plain dict {tags, fields} (unit-testable
    without an InfluxDB client)."""
    # ROUTER identifies the exporting router per datagram so a single
    # device is filterable in queries: sFlow carries its configured
    # agent-address in the header (agentIP, already parsed by sflow.py);
    # NetFlow v5 packets have no agent field, so the UDP peer address
    # (exporterIP, stamped in _handle) is used. INFLUX_ROUTER_TAG is a
    # fallback for records that carry neither (legacy/manual injection).
    router = rec.get("agentIP") or rec.get("exporterIP") or ROUTER_TAG
    tags = {"MACHINE": MACHINE_TAG, "ROUTER": router}
    fields = {
        "dstAddr": rec.get("dstAddr") or "",
        "dstAddrType": _ip_classifier(rec.get("dstAddr")),
        "srcAddr": rec.get("srcAddr") or "",
        "srcAddrType": _ip_classifier(rec.get("srcAddr")),
        # nextHop: sFlow carries it in SFLFLOW_EX_ROUTER/_EX_GATEWAY flow
        # elements (decoded since the issue #15 fix), but psample-based
        # agents (VyOS) never emit those elements. When no router element
        # was present, the exporting agent is the router that forwarded
        # the sampled packet, so fall back to its address — same
        # convention as the #11 ROUTER-tag derivation (agentIP is only
        # set on sFlow records; NetFlow v5 keeps its wire next_hop,
        # including 0.0.0.0 for directly-connected flows per issue #14).
        "nextHop": rec.get("nextHop") or rec.get("agentIP") or "",
        "nextHopType": _ip_classifier(rec.get("nextHop")
                                       or rec.get("agentIP")),
        "inPackt": int(rec.get("inPackt") or 0),
        "outPakt": int(rec.get("outPakt") or 0),
        "srcPort": int(rec.get("srcPort") or 0),
        "dstPort": int(rec.get("dstPort") or 0),
        "tcpFlags": int(rec.get("tcpFlags") or 0),
        "tos": int(rec.get("tos") or 0),
        "srcAS": int(rec.get("srcAS") or 0),
        "dstAS": int(rec.get("dstAS") or 0),
        "srcMask": int(rec.get("srcMask") or 0),
        "dstMask": int(rec.get("dstMask") or 0),
        "dstCntr": country_of(rec.get("dstAddr")),
        "srcCntr": country_of(rec.get("srcAddr")),
        "proto": int(rec.get("protoNum") or 0),
    }
    tags["proto"] = manWhatTheProto(int(rec.get("protoNum") or 0)) or "OTHER"
    for key in ("inptInt", "outptInt", "frstSwtchd", "lstSwtchd", "frameLen"):
        v = rec.get(key)
        if v is not None:
            fields[key] = int(v)
    for key in ("inptName", "outptName"):
        v = rec.get(key)
        if v:
            fields[key] = str(v)
    if rec.get("sampleRate"):
        fields["sampleRate"] = int(rec["sampleRate"])
    if rec.get("vlanIn"):
        fields["vlanIn"] = int(rec["vlanIn"])
    if rec.get("vlanOut"):
        fields["vlanOut"] = int(rec["vlanOut"])
    return {"tags": tags, "fields": fields}


def point_from_data(data):
    p = Point(f"{MEASUREMENT}-script")
    for k, v in data["tags"].items():
        p = p.tag(k, v)
    for k, v in data["fields"].items():
        p = p.field(k, v)
    # Points carry no distinguishing timestamp of their own. Without an
    # explicit time, InfluxDB stamps every row of one write request with the
    # same ingestion timestamp, so flows sharing MACHINE/ROUTER/proto tags
    # overwrite each other in storage (silent data loss — observed: 53
    # records in, 25 points stored). Assign a strictly increasing arrival
    # timestamp per point instead; uniqueness also fixes multi-datagram
    # bursts that used to need INFLX_SEPARATE_POINTS.
    return p.time(_next_point_ts_ns(), write_precision=WritePrecision.NS)


# ---- main loop ------------------------------------------------------------
def _bind(port, family_note):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 * 1024 * 1024)
    sock.bind((BIND_IP, int(port)))
    print(f"[collect] listening {family_note} on {BIND_IP}:{port}")
    return sock


def _handle(payload, kind, stats, write_api, peer_ip=""):
    """Decode one datagram and write its flows. Returns records written."""
    try:
        if kind == "sflow":
            dg = sflow.parse_datagram(payload)
            flows = [sflow_to_canonical(f) for f in dg["flows"]]
        else:
            pkt = netflow_v5.parse_packet(payload)
            flows = [netflow_v5_to_canonical(f, pkt["header"])
                     for f in pkt["flows"]]
            # NetFlow v5 has no agent-address in the packet; remember who
            # actually sent it (used as the ROUTER tag downstream).
            for f in flows:
                f["exporterIP"] = peer_ip
    except (sflow.SFlowParseError, netflow_v5.NetFlowParseError) as e:
        stats["parse_errors"] += 1
        if (stats["parse_errors"] in (1, 10, 100)
                or stats["parse_errors"] % 1000 == 0):
            print(f"[warn] {kind} parse error #{stats['parse_errors']}: {e}",
                  flush=True)
        return 0

    if not flows:
        stats["datagrams_no_flows"] += 1
        return 0

    points = [point_from_data(record_to_point_data(f)) for f in flows]
    try:
        write_api.write(bucket=BUCKET, org=ORG, record=points)
    except Exception as e:
        stats["write_errors"] += 1
        print(f"[error] influx write failed ({len(points)} points): {e}",
              flush=True)
        return 0

    stats["packets"] += 1
    stats["records"] += len(points)
    if stats["records"] // RECORD_STAT_EVERY != (
            stats["records"] - len(points)) // RECORD_STAT_EVERY:
        print(f"[stat] {stats['packets']} datagrams, {stats['records']} "
              f"records, {stats['parse_errors']} parse errors, "
              f"{stats['write_errors']} write errors", flush=True)
    if INFLX_SEPARATE_POINTS > 0:
        time.sleep(INFLX_SEPARATE_POINTS)
    return len(points)


def main():
    missing = [name for name, val in
               (("INFLUX_TOKEN", TOKEN), ("INFLUX_BUCKET", BUCKET),
                ("INFLUX_ORG", ORG), ("INFLUX_URL", URL))
               if val == "NotPresent"]
    if missing:
        print(f"[fatal] missing configuration: {', '.join(missing)} "
              f"(see NetFlowInflux.env)", file=sys.stderr)
        return 1

    socks = {}
    if NETFLOW_PORT.lower() not in ("off", "none", ""):
        socks[_bind(NETFLOW_PORT, "NetFlow v5")] = "netflow_v5"
    if SFLOW_PORT.lower() not in ("off", "none", ""):
        socks[_bind(SFLOW_PORT, "sFlow v5")] = "sflow"
    if not socks:
        print("[fatal] both listeners disabled", file=sys.stderr)
        return 1

    client = influxdb_client.InfluxDBClient(URL, TOKEN, ORG)
    write_api = client.write_api(write_options=SYNCHRONOUS)

    stats = {"packets": 0, "records": 0, "parse_errors": 0,
             "write_errors": 0, "datagrams_no_flows": 0}
    print(f"[collect] ready -> influx {URL} bucket={BUCKET} org={ORG} "
          f"measurement={MEASUREMENT}-script "
          f"tags MACHINE={MACHINE_TAG} "
          f"ROUTER=<agent-address/exporter per datagram, fallback "
          f"{ROUTER_TAG}> "
          f"ip2loc={'on' if USE_IP2LOC else 'off'}", flush=True)

    try:
        while True:
            readable, _, _ = select.select(list(socks), [], [], 30)
            for sock in readable:
                payload, addr = sock.recvfrom(65535)
                _handle(payload, socks[sock], stats, write_api, addr[0])
    except KeyboardInterrupt:
        pass
    print(f"[stop] {stats}", flush=True)
    client.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
