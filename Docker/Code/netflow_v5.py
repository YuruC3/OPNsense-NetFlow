#!/usr/bin/env python3
"""
NetFlow v5 (Cisco) packet parser — pure stdlib, no dependencies.

Field names and struct layout match the `netflow` PyPI package
(netflow/v5.py, format "!IIIHHIIIIHHxBBBHHBBxx", 48-byte records) so the
writer pipeline handles v5 and sFlow records identically. IPv4 fields are
returned as int (like the old package); INFLUXDB.py converts to strings.

Reference: Cisco NetFlow v5 export format
https://www.cisco.com/c/en/us/td/docs/net_mgmt/netflow_collection_engine/3-6/user/guide/format.html
"""

import struct

RECORD_FMT = "!IIIHHIIIIHHxBBBHHBBxx"  # 48 bytes
HEADER_FMT = "!HHIIIIBBH"              # 24 bytes
RECORD_LEN = 48
HEADER_LEN = 24

_FIELDS = (
    "IPV4_SRC_ADDR",
    "IPV4_DST_ADDR",
    "NEXT_HOP",
    "INPUT",
    "OUTPUT",
    "IN_PACKETS",
    "IN_OCTETS",
    "FIRST_SWITCHED",
    "LAST_SWITCHED",
    "SRC_PORT",
    "DST_PORT",
    # byte 36: padding
    "TCP_FLAGS",
    "PROTO",
    "TOS",
    "SRC_AS",
    "DST_AS",
    "SRC_MASK",
    "DST_MASK",
    # bytes 46-47: padding
)


class NetFlowParseError(ValueError):
    """Raised when a payload cannot be decoded as a NetFlow v5 packet."""


def parse_packet(payload):
    """Parse a NetFlow v5 export packet.

    Returns a dict:
      version, count, uptime, timestamp, timestamp_nano, sequence,
      engine_type, engine_id, sampling_interval,
      flows: list of dicts with the v5 field names above.
    Raises NetFlowParseError on malformed input (this is what keeps a
    rogue sFlow datagram on the same port from being mis-decoded).
    """
    if len(payload) < HEADER_LEN:
        raise NetFlowParseError(
            f"packet too short for v5 header: {len(payload)} bytes"
        )
    pack = struct.unpack(HEADER_FMT, payload[:HEADER_LEN])
    header = {
        "version": pack[0],
        "count": pack[1],
        "uptime": pack[2],
        "timestamp": pack[3],
        "timestamp_nano": pack[4],
        "sequence": pack[5],
        "engine_type": pack[6],
        "engine_id": pack[7],
        "sampling_interval": pack[8],
    }
    if header["version"] != 5:
        raise NetFlowParseError(f"not a NetFlow v5 packet (version {pack[0]})")
    # sFlow v5 datagrams start with a 0x00000005 u32 which reads as
    # version=0 here; a count of 0 is also always bogus for v5 exports.
    if header["count"] == 0:
        raise NetFlowParseError("v5 packet with zero records")
    expected = HEADER_LEN + header["count"] * RECORD_LEN
    if len(payload) != expected:
        raise NetFlowParseError(
            f"length mismatch: header claims {header['count']} records "
            f"({expected} bytes), payload is {len(payload)} bytes"
        )
    flows = []
    for i in range(header["count"]):
        off = HEADER_LEN + i * RECORD_LEN
        rec = struct.unpack(RECORD_FMT, payload[off:off + RECORD_LEN])
        flows.append(dict(zip(_FIELDS, rec)))
    return {"header": header, "flows": flows}


def is_netflow_v5(payload):
    """Heuristic check for shared-port demultiplexing (ports are preferred)."""
    if len(payload) < HEADER_LEN:
        return False
    version, count = struct.unpack_from("!HH", payload, 0)
    return version == 5 and 0 < count <= (len(payload) - HEADER_LEN) // RECORD_LEN
