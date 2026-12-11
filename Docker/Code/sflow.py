#!/usr/bin/env python3
"""
Minimal sFlow (v5) datagram parser — pure stdlib, no dependencies.

Field layouts are taken from the InMon host-sflow agent (src/sflow/sflow.h),
which is the sender embedded in VyOS ("set system sflow ..." runs hsflowd;
verified against VyOS 2026.03 / circinus, agent on NOZOMI). Key points
that RFC 3176-era parsers get wrong:

  - Datagram header carries a u32 `sub_agent_id` (hsflowd uses 100000),
    NOT the agent_as u64 pair from the RFC. A length-closing sniff accepts
    both layouts.
  - Expanded flow samples (format 3) use an 11-word header:
    seq, ds_class, ds_index, rate, sample_pool, drops,
    input_format, input, output_format, output, num_elements.
    input == 0x3FFFFFFF means "internal interface" (kernel packet
    sampling — what VyOS does).
  - The packet-header element (format 1) is:
    protocol, frame_length, stripped, header_length, header bytes.
    The framing protocol says where the capture starts: Ethernet (1)
    begins at L2, but IPV4/IPV6_Content (11/12) begin at the bare IP
    header — hsflowd uses those for L3/routed and tunnel-interface
    sampling, which is why IPv6 flows used to land with empty
    addresses when only the Ethernet path was decoded (issue #16).
    L3/L4 information must be decoded from the captured bytes itself
    (hsflowd does not send separate IPv4/IPv6 header elements; the old
    1002/1003 elements are still accepted for other senders).
  - Format 1043 (extended precision timestamp) gives real UNIX time in
    nanoseconds — far better than extrapolating agent uptime.

Tested against a real capture from VyOS 2026.03 (NOZOMI, eth2, rate 1000):
all 25 datagrams decode, element boundaries close exactly.
"""

import ipaddress
import struct

SFLOW_VERSION = 5

# sample type tags (enterprise 0): format numbers
_FLOW_SAMPLE = 1
_FLOW_SAMPLE_EXPANDED = 3
_COUNTER_SAMPLE = 2
_COUNTER_SAMPLE_EXPANDED = 4

# flow element formats (enterprise 0)
_FL_HEADER = 1
_FL_SWITCH = 2
_FL_ETHERNET = 1001      # legacy (softflowd-style raw frame element)
_FL_IPV4 = 1002          # legacy separate IPv4 header element
_FL_IPV6 = 1003          # legacy separate IPv6 header element
_FL_PRECISION_TS = 1043  # extended precision timestamp (u64 ns since epoch)

# sFlow "internal interface" marker (sflow.h SFL_INTERNAL_INTERFACE)
_IF_INTERNAL = 0x3FFFFFFF

# header-element framing protocols (sflow.h SFLHeader_Protocol)
_HDR_ETHERNET = 1        # capture starts at the L2 header (MACs present)
_HDR_IPV4_CONTENT = 11   # capture starts at a bare IPv4 header (no L2)
_HDR_IPV6_CONTENT = 12   # capture starts at a bare IPv6 header (no L2)

# legacy IP header element payload lengths
_IP_HDR_V4_LEN = 21
_IP_HDR_V6_LEN = 58

_ETH_TYPE_IPV4 = 0x0800
_ETH_TYPE_IPV6 = 0x86DD
_ETH_TYPES_VLAN = (0x8100, 0x88a8)


class SFlowParseError(ValueError):
    """Raised when a datagram cannot be decoded as an sFlow v5 datagram."""


class _Reader:
    """Big-endian cursor over a bytes buffer."""

    __slots__ = ("buf", "pos", "end")

    def __init__(self, buf):
        self.buf = buf
        self.pos = 0
        self.end = len(buf)

    def _need(self, n):
        if self.pos + n > self.end:
            raise SFlowParseError(
                f"truncated datagram: need {n} bytes at offset {self.pos}, "
                f"have {self.end - self.pos}"
            )

    def u32(self):
        self._need(4)
        (v,) = struct.unpack_from("!I", self.buf, self.pos)
        self.pos += 4
        return v

    def u64(self):
        self._need(8)
        (v,) = struct.unpack_from("!Q", self.buf, self.pos)
        self.pos += 8
        return v

    def block(self, length):
        self._need(length)
        blk = memoryview(self.buf)[self.pos:self.pos + length]
        self.pos += length
        return blk

    def remaining(self):
        return self.end - self.pos


def _ip4(r):
    return str(ipaddress.IPv4Address(bytes(r.block(4))))


def _ip6(r):
    return str(ipaddress.IPv6Address(bytes(r.block(16))))


def _maybe_ip(r):
    """Read a network address: AF 1 = IPv4, AF 2 = IPv6. Returns str."""
    af = r.u32()
    if af == 1:
        return _ip4(r)
    if af == 2:
        return _ip6(r)
    raise SFlowParseError(f"unsupported address family {af}")


def _decode_l4(ip_bytes, off, cur):
    """TCP/UDP ports and TCP flags at `off` inside an IP header region."""
    proto = cur["protoNum"]
    if proto in (6, 17) and len(ip_bytes) >= off + 4:
        cur["srcPort"], cur["dstPort"] = struct.unpack_from("!HH", ip_bytes, off)
        if proto == 6 and len(ip_bytes) >= off + 14:
            cur["tcpFlags"] = ip_bytes[off + 13]


# IPv6 extension headers skipped to reach the real L4 header:
# 0 hopopt, 43 routing, 44 frag, 51 AH, 60 dest-opts
_V6_EXT = frozenset((0, 43, 44, 51, 60))


def _decode_ip4(ip, cur):
    """Bare IPv4 header: Ethernet payload or an IPV4_CONTENT capture."""
    if len(ip) < 20:
        return
    ihl = (ip[0] & 0x0F) * 4
    cur["protoNum"] = ip[9]
    cur["tos"] = ip[1]
    cur["srcAddr"] = str(ipaddress.IPv4Address(ip[12:16]))
    cur["dstAddr"] = str(ipaddress.IPv4Address(ip[16:20]))
    _decode_l4(ip, ihl, cur)


def _decode_ip6(ip, cur):
    """Bare IPv6 header: Ethernet payload or an IPV6_CONTENT capture.
    Walks extension headers so protoNum/ports carry the real L4 PDU
    instead of HOPOPT/0 when extension headers are present."""
    if len(ip) < 40:
        return
    cur["tos"] = ((ip[0] & 0x0F) << 4) | (ip[1] >> 4)
    cur["srcAddr"] = str(ipaddress.IPv6Address(ip[8:24]))
    cur["dstAddr"] = str(ipaddress.IPv6Address(ip[24:40]))
    proto = ip[6]
    off = 40
    while proto in _V6_EXT and off + 2 <= len(ip):
        if proto == 44:  # fragment header: fixed 8 bytes
            nxt, step = ip[off], 8
        elif proto == 51:  # AH: (len + 2) four-byte words
            nxt, step = ip[off], (ip[off + 1] + 2) * 4
        else:  # hopopt / routing / dest-opts: (len + 1) eight-byte words
            nxt, step = ip[off], (ip[off + 1] + 1) * 8
        if off + step > len(ip):
            break
        proto, off = nxt, off + step
    cur["protoNum"] = proto
    _decode_l4(ip, off, cur)


def _decode_frame(hdr, cur):
    """Decode a captured Ethernet frame: MACs, VLANs, IPv4/IPv6, L4."""
    if len(hdr) < 14:
        return
    cur["srcMAC"] = ":".join(f"{b:02x}" for b in hdr[6:12])
    cur["dstMAC"] = ":".join(f"{b:02x}" for b in hdr[0:6])
    eth_type = struct.unpack_from("!H", hdr, 12)[0]
    off = 14
    while eth_type in _ETH_TYPES_VLAN and len(hdr) >= off + 4:
        if not cur["vlanIn"]:
            # TCI sits at off (VID = low 12 bits); inner ethertype at off+2
            cur["vlanIn"] = struct.unpack_from("!H", hdr, off)[0] & 0x0FFF
        eth_type = struct.unpack_from("!H", hdr, off + 2)[0]
        off += 4
    if eth_type == _ETH_TYPE_IPV4:
        _decode_ip4(hdr[off:], cur)
    elif eth_type == _ETH_TYPE_IPV6:
        _decode_ip6(hdr[off:], cur)


def _decode_ip_element(blk, cur):
    """Legacy IPv4/IPv6 header element (some senders omit these)."""
    r = _Reader(bytes(blk))
    if len(blk) == _IP_HDR_V4_LEN:
        cur["protoNum"] = r.u32()
        cur["srcAddr"] = _ip4(r)
        cur["dstAddr"] = _ip4(r)
        cur["tos"] = r.u32()
    elif len(blk) == _IP_HDR_V6_LEN:
        r.u32()  # reserved/protocol padding in older encodings
        cur["srcAddr"] = _ip6(r)
        cur["dstAddr"] = _ip6(r)
        r.u32()  # flow_label
        cur["protoNum"] = r.u32()  # next_header
        r.u32()  # hop_limit
    else:
        raise SFlowParseError(f"unexpected IP header element length {len(blk)}")


def _decode_header_element(blk, cur):
    """FLOW_RECORD_HEADER (format 1) per current sflow.h:
    protocol, frame_length, stripped, header_length, header bytes.

    The framing protocol selects the layout of the captured bytes:
    Ethernet (1) starts at L2, while IPV4/IPV6_Content (11/12) are
    kernel/L3 captures that start straight at the IP header and carry
    no MACs — decoding those as Ethernet produced empty addresses
    (issue #16)."""
    h = _Reader(bytes(blk))
    cur["protocol"] = h.u32()
    cur["frameLen"] = h.u32()
    cur["stripped"] = h.u32()
    hlen = h.u32()
    if hlen > h.remaining():
        raise SFlowParseError(
            f"header element declares {hlen} bytes, only {h.remaining()} present"
        )
    hdr = bytes(h.block(hlen))
    proto = cur["protocol"]
    if proto == _HDR_IPV4_CONTENT:
        _decode_ip4(hdr, cur)
    elif proto == _HDR_IPV6_CONTENT:
        _decode_ip6(hdr, cur)
    else:
        # Ethernet (1) and any other framing that still starts at L2
        _decode_frame(hdr, cur)


def _decode_ethernet_element(blk, cur):
    """Legacy softflowd-style raw frame element."""
    r = _Reader(bytes(blk))
    r.u32()            # packet length as captured
    r.u32()            # stripped bytes
    r.u32()            # header protocol
    frame_len = r.u32()
    if frame_len:
        cur["frameLen"] = frame_len
    cap_len = r.u32()
    hdr = bytes(r.block(cap_len))
    _decode_frame(hdr, cur)


def _new_record():
    return {
        "srcAddr": None, "dstAddr": None, "nextHop": None,
        "srcMask": 0, "dstMask": 0, "inPackt": 1, "outPakt": 0,
        "srcPort": 0, "dstPort": 0, "protoNum": 0, "tcpFlags": 0, "tos": 0,
        "frameLen": 0, "stripped": 0, "vlanIn": 0, "vlanOut": 0,
        "srcAS": 0, "dstAS": 0,
        "srcMAC": None, "dstMAC": None,
        "inptInt": None, "outptInt": None, "inptName": None, "outptName": None,
    }


def _decode_flow_sample(blk, meta):
    """Decode a Flow (format 1) or Expanded Flow (format 3) sample as laid
    out by current host-sflow/sflow.h. Returns list of flow record dicts."""
    r = _Reader(bytes(blk))
    sample_seq = r.u32()
    if meta["expanded"]:
        ds_class = r.u32()
        ds_index = r.u32()
    else:
        source_id = r.u32()  # (ds_class << 29) | ds_index
        ds_class = (source_id >> 29) & 0x7
        ds_index = source_id & 0x1FFFFFFF
    sampling_rate = r.u32()
    sample_pool = r.u32()
    r.u32()  # drops (agent-wide, not per sample packet)
    def read_index_value():
        """Expanded samples prefix each index with an SFLValue format:
        0=ifindex, 1=ifname, 2=ifdatapath, 3=string, 4=ifmetric."""
        fmt = r.u32()
        if fmt == 3:  # string form: a length-prefixed name, not an index
            slen = r.u32()
            r.block(slen)
            r.pos += (-slen) % 4
            return None
        return r.u32()

    if meta["expanded"]:
        input_v = read_index_value()
        output_v = read_index_value()
    else:
        # classic layout: plain u32, direction in the top 3 bits
        input_v = r.u32() & 0x1FFFFFFF
        output_v = r.u32() & 0x1FFFFFFF
    inpt_int = None if input_v in (None, _IF_INTERNAL) else input_v
    outpt_int = None if output_v in (None, _IF_INTERNAL) else output_v

    n_el = r.u32()
    flows = []
    cur = None
    ts_ns = None

    def close(rec):
        if rec is None or not rec.get("hasHeader"):
            return
        out = dict(rec)
        out.pop("hasHeader", None)
        out["sampleRate"] = sampling_rate
        out["pool"] = sample_pool
        out["sampleSeq"] = sample_seq
        out["dsClass"] = ds_class
        out["dsIndex"] = ds_index
        out["inptInt"] = rec.get("inptInt", inpt_int)
        if out["inptInt"] is None:
            out["inptInt"] = inpt_int
        out["outptInt"] = rec.get("outptInt", outpt_int)
        if out["outptInt"] is None:
            out["outptInt"] = outpt_int
        # one sample represents one observed packet; octets carry the frame
        # length so `bytes = sum(outPakt)` and `packets = sum(inPackt) * rate`
        # style dashboards work (rate kept separate, never multiplied here).
        out["inPackt"] = 1
        out["outPakt"] = out["frameLen"]
        out["agentIP"] = meta["agentIP"]
        out["datagramSequence"] = meta["sequence"]
        out["tsNs"] = ts_ns
        out["collectionTime"] = (ts_ns // 1_000_000) if ts_ns else None
        flows.append(out)

    for _ in range(n_el):
        tag = r.u32()
        enterprise = tag >> 12
        fmt = tag & 0xFFF
        enclen = r.u32()
        enc = r.block(enclen)
        r.pos += (-enclen) % 4
        if enterprise != 0:
            continue  # vendor element, skipped by length
        if fmt == _FL_HEADER:
            close(cur)
            cur = _new_record()
            _decode_header_element(bytes(enc), cur)
            cur["hasHeader"] = True
        elif fmt == _FL_PRECISION_TS:
            if enclen >= 8:
                (ts_ns,) = struct.unpack_from("!Q", enc, 0)
        elif fmt == _FL_SWITCH:
            if cur is None:
                cur = _new_record()
            sw = _Reader(bytes(enc))
            src_vlan = sw.u32()
            sw.u32()  # src priority
            dst_vlan = sw.u32()
            sw.u32()  # dst priority
            if src_vlan and not cur["vlanIn"]:
                cur["vlanIn"] = src_vlan
            if dst_vlan and not cur["vlanOut"]:
                cur["vlanOut"] = dst_vlan
        elif fmt in (_FL_IPV4, _FL_IPV6):
            if cur is None:
                cur = _new_record()
            _decode_ip_element(bytes(enc), cur)
            cur["hasHeader"] = True
        elif fmt == _FL_ETHERNET:
            if cur is None:
                cur = _new_record()
            _decode_ethernet_element(bytes(enc), cur)
            cur["hasHeader"] = True
        # everything else (router, gateway, extended stats, unknown
        # vendors) is skipped by its consumed length

    close(cur)
    return flows


KNOWN_SAMPLE_TYPES = (_FLOW_SAMPLE, _FLOW_SAMPLE_EXPANDED,
                      _COUNTER_SAMPLE, _COUNTER_SAMPLE_EXPANDED)


def _walk_closes(data, hdr_end, ns):
    """True if ns samples starting at hdr_end each fit their declared
    length and consume the datagram exactly."""
    pos = hdr_end
    for _ in range(ns):
        if pos + 8 > len(data):
            return False
        tag, slen = struct.unpack_from("!II", data, pos)
        if (tag & 0xFFF) not in KNOWN_SAMPLE_TYPES or slen > len(data) - pos - 8:
            return False
        pos += 8 + slen
    return pos == len(data)


def parse_datagram(data):
    """Parse one sFlow v5 datagram payload.

    Current host-sflow (VyOS) writes a u32 sub_agent_id where RFC 3176
    defined an agent_as u64, shifting the header by 4 bytes. Both
    layouts are accepted: the header offset whose sample list closes
    exactly against the datagram length wins.

    Returns a dict:
      version, agentIP, subAgent (u32 id; legacy ASN when u64 form seen),
      sequence, upTime, samples,
      flows (list of flow record dicts),
    parse errors are raised as SFlowParseError.
    """
    r = _Reader(data)
    version = r.u32()
    if version != SFLOW_VERSION:
        raise SFlowParseError(f"unsupported sFlow version {version}")
    agent_ip = _maybe_ip(r)
    w_a = r.u32()
    w_b = r.u32()
    # standard agent_as u64: samples begin at r.pos + 12 (seq, up, ns)
    # host-sflow u32 sub_agent_id: samples begin at r.pos + 8
    if _walk_closes(data, r.pos + 12, struct.unpack_from("!I", data, r.pos + 8)[0]):
        sub_agent = (w_a << 32) | w_b
        sequence = r.u32()
        up_time = r.u32()
        ns = r.u32()
    elif _walk_closes(data, r.pos + 8, struct.unpack_from("!I", data, r.pos + 4)[0]):
        sub_agent = w_a
        sequence = w_b  # sub_agent_id producers put sequence right after
        up_time = r.u32()
        ns = r.u32()
    else:
        raise SFlowParseError("cannot align sample list in datagram header")
    dg = {
        "version": version,
        "agentIP": agent_ip,
        "subAgent": sub_agent,
        "agentAsn": sub_agent,  # kept for pipeline compatibility
        "sequence": sequence,
        "upTime": up_time,
        "samples": ns,
        "flows": [],
    }
    for _ in range(ns):
        tag = r.u32()
        enterprise = tag >> 12
        fmt = tag & 0xFFF
        slen = r.u32()
        if slen > r.remaining():
            raise SFlowParseError(
                f"sample length {slen} exceeds remaining {r.remaining()}"
            )
        sample = r.block(slen)
        if enterprise != 0:
            continue  # enterprise-specific sample
        if fmt in (_FLOW_SAMPLE, _FLOW_SAMPLE_EXPANDED):
            meta = {"agentIP": agent_ip, "sequence": sequence,
                    "expanded": fmt == _FLOW_SAMPLE_EXPANDED}
            dg["flows"].extend(_decode_flow_sample(sample, meta))
        elif fmt in (_COUNTER_SAMPLE, _COUNTER_SAMPLE_EXPANDED):
            pass  # counter samples ignored for the flows pipeline
        # length-based skip keeps unknown sample types forward-compatible
    return dg


def is_sflow_v5(payload):
    """Cheap heuristic for demultiplexing a UDP payload. Port-based
    dispatch is preferred; this is a fallback for shared ports."""
    if len(payload) < 28:
        return False
    (version,) = struct.unpack_from("!I", payload, 0)
    if version != SFLOW_VERSION:
        return False
    af = struct.unpack_from("!I", payload, 4)[0]
    base = 12 if af == 1 else 24  # ver + af + agent address
    if af not in (1, 2) or len(payload) < base + 16:
        return False
    for hdr_end in (base + 12, base + 16):  # u32 sub-agent | u64 ASN
        if len(payload) >= hdr_end:
            ns = struct.unpack_from("!I", payload, hdr_end - 4)[0]
            if 0 < ns < 1024:
                return True
    return False
