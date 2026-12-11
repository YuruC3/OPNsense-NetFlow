"""Parser tests for the sFlow v5 and NetFlow v5 decoders.

Run: python3 -m unittest discover -s tests -v
Fixtures: NOZOMI sFlow capture (25 real datagrams from VyOS 2026.03,
sent by hsflowd: agent 127.0.0.1 [agent-interface lo], ds eth2 ifIndex 4,
sampling rate 1000, extended flow samples format 3).
"""
import os
import socket
import struct
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "Docker", "Code"))
sys.path.insert(0, HERE)

import netflow_v5  # noqa: E402
import sflow  # noqa: E402
from pcap_reader import udp_packets  # noqa: E402

PCAP = os.path.join(HERE, "fixtures", "sFlowSampleNOZOMI.pcap")


class SFlowRealCapture(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.datagrams = [sflow.parse_datagram(p) for p in udp_packets(PCAP)]
        cls.flows = [f for dg in cls.datagrams for f in dg["flows"]]

    def test_capture_holds_25_datagrams(self):
        self.assertEqual(len(self.datagrams), 25)

    def test_all_datagrams_are_v5_from_nozomi_agent(self):
        for dg in self.datagrams:
            self.assertEqual(dg["version"], 5)
            # `set system sflow agent-interface lo` -> agent address lo
            self.assertEqual(dg["agentIP"], "127.0.0.1")
            # host-sflow writes a u32 sub_agent_id (default 100000)
            self.assertEqual(dg["subAgent"], 100000)
            self.assertGreaterEqual(dg["samples"], 1)

    def test_datagram_sequences_are_monotonic(self):
        seqs = [dg["sequence"] for dg in self.datagrams]
        self.assertEqual(seqs, list(range(seqs[0], seqs[0] + len(seqs))))

    def test_counter_and_flow_datagrams(self):
        # 3 counter-sample datagrams (polling interval), 22 with flows
        zero = [dg for dg in self.datagrams if not dg["flows"]]
        self.assertEqual(len(zero), 3)
        self.assertGreaterEqual(len(self.flows), 51)

    def test_flows_are_sane(self):
        for f in self.flows:
            self.assertTrue(f["srcAddr"], "empty srcAddr")
            self.assertTrue(f["dstAddr"], "empty dstAddr")
            self.assertIn(f["protoNum"], (6, 17))
            self.assertLessEqual(f["srcPort"], 65535)
            self.assertLessEqual(f["dstPort"], 65535)
            self.assertEqual(f["sampleRate"], 1000)  # VyOS default rate
            self.assertEqual(f["dsIndex"], 4)        # eth2 ifIndex
            self.assertEqual(f["inPackt"], 1)
            self.assertEqual(f["outPakt"], f["frameLen"])
            self.assertGreater(f["frameLen"], 0)
            # sampled on eth2: exactly one side is the interface index,
            # the other is the internal-interface marker (None here)
            self.assertNotEqual(f["inptInt"], f["outptInt"])
            self.assertIn(4, (f["inptInt"], f["outptInt"]))

    def test_precision_timestamp_is_real_epoch_time(self):
        ts = sorted(f["tsNs"] for f in self.flows if f["tsNs"])
        self.assertGreaterEqual(len(ts), 51)
        # capture spans ~50s of a real day (2026-12-06)
        self.assertGreater(ts[0] / 1e9, 1_767_225_600)   # after 2026-01-01
        self.assertLess(ts[-1] / 1e9, 1_830_297_600)     # before 2028-01-01
        self.assertLess(ts[-1] - ts[0], 120 * 1e9)       # window < 2 min

    def test_known_conversation_present(self):
        # Netflix edge 37.109.178.46:80 <-> 192.168.10.24 was in the capture
        pairs = {(f["srcAddr"], f["srcPort"], f["dstAddr"], f["dstPort"])
                 for f in self.flows}
        self.assertIn(("37.109.178.46", 80, "192.168.10.24", 54884), pairs)
        self.assertIn(("192.168.10.24", 54884, "37.109.178.46", 80), pairs)

    def test_frame_headers_decoded_to_macs(self):
        for f in self.flows:
            self.assertRegex(f["srcMAC"], r"^([0-9a-f]{2}:){5}[0-9a-f]{2}$")
            self.assertRegex(f["dstMAC"], r"^([0-9a-f]{2}:){5}[0-9a-f]{2}$")


def _u8(v):
    return struct.pack("!B", v)


def _u32(v):
    return struct.pack("!I", v)


def _flow_element(fmt, body):
    enc = _u32(fmt) + _u32(len(body)) + body
    return enc + b"\x00" * ((-len(body)) % 4)


def _hdr_element(proto, frame_len, stripped, hdr_bytes):
    body = (_u32(proto) + _u32(frame_len) + _u32(stripped)
            + _u32(len(hdr_bytes)) + hdr_bytes)
    return _flow_element(1, body)


def _expanded_sample(elements, input_val=3, output_val=0):
    body = (_u32(1) + _u32(0) + _u32(4) + _u32(1000) + _u32(1000) + _u32(0)
            + _u32(0) + _u32(input_val) + _u32(0) + _u32(output_val)
            + _u32(len(elements)) + b"".join(elements))
    return _u32(3) + _u32(len(body)) + body  # format 3, enterprise 0


def _datagram(samples):
    # host-sflow header layout: u32 sub_agent_id, sequence, up_time, ns
    return (_u32(5) + _u32(1) + socket.inet_aton("10.0.0.1")
            + _u32(100000) + _u32(7) + _u32(0) + _u32(len(samples))
            + b"".join(samples))


class SFlowContentHeaderElements(unittest.TestCase):
    """Issue #16: header elements with framing protocol 11/12 (IPV4/IPV6
    _CONTENT) carry a bare IP packet — no Ethernet header, no MACs.
    Observed on SHUN (VyOS) for BFD/L3-sampled traffic; before the fix
    these decoded to empty srcAddr/dstAddr."""

    @staticmethod
    def _udp4(src, dst, sport, dport, proto=17):
        payload = struct.pack("!HHHH", sport, dport, 8, 0)
        total = 20 + len(payload)
        return (b"\x45\x00" + struct.pack("!H", total) + _u32(0)
                + _u8(64) + _u8(proto) + b"\x00\x00"
                + socket.inet_aton(src) + socket.inet_aton(dst) + payload)

    @staticmethod
    def _v6(src, dst, next_hdr, ext, payload):
        return (b"\x60\x00\x00\x00" + struct.pack("!H", len(ext) + len(payload))
                + _u8(next_hdr) + _u8(64)
                + socket.inet_pton(socket.AF_INET6, src)
                + socket.inet_pton(socket.AF_INET6, dst) + ext + payload)

    @staticmethod
    def _tcp(sport, dport, flags=0x12):
        # data-offset byte and flags share the same u16 at offset 12
        return struct.pack("!HHIIHHHH", sport, dport, 0, 0,
                           (5 << 12) | flags, 1024, 0, 0)

    @staticmethod
    def _udp(sport, dport):
        return struct.pack("!HHHH", sport, dport, 8, 0)

    def test_ipv4_content_element_yields_addresses(self):
        # mirrors the SHUN capture's BFD flows (hsflowd L3 sampling)
        pkt = self._udp4("10.0.8.14", "10.0.8.13", 49155, 3784)
        f = sflow.parse_datagram(
            _datagram([_expanded_sample([_hdr_element(11, 70, 0, pkt)])])
        )["flows"][0]
        self.assertEqual(f["srcAddr"], "10.0.8.14")
        self.assertEqual(f["dstAddr"], "10.0.8.13")
        self.assertEqual(f["protoNum"], 17)
        self.assertEqual((f["srcPort"], f["dstPort"]), (49155, 3784))
        self.assertEqual(f["protocol"], 11)
        self.assertEqual(f["frameLen"], 70)
        # L3 capture: there are no MACs to report
        self.assertIsNone(f["srcMAC"])
        self.assertIsNone(f["dstMAC"])

    def test_ipv6_content_element_yields_addresses(self):
        pkt = self._v6("2001:db8::1", "2001:db8::2", 6, b"",
                       self._tcp(51234, 443))
        f = sflow.parse_datagram(
            _datagram([_expanded_sample([_hdr_element(12, 80, 0, pkt)])])
        )["flows"][0]
        self.assertEqual(f["srcAddr"], "2001:db8::1")
        self.assertEqual(f["dstAddr"], "2001:db8::2")
        self.assertEqual(f["protoNum"], 6)
        self.assertEqual((f["srcPort"], f["dstPort"]), (51234, 443))
        self.assertEqual(f["tcpFlags"], 0x12)

    def test_ipv6_content_extension_headers_walked(self):
        # HOPOPT then UDP: protoNum must be 17 with ports, not HOPOPT/0
        hopopt = _u8(17) + _u8(0) + b"\x00" * 6
        pkt = self._v6("2001:db8::1", "2001:db8::2", 0, hopopt,
                       self._udp(51234, 443))
        f = sflow.parse_datagram(
            _datagram([_expanded_sample([_hdr_element(12, 90, 0, pkt)])])
        )["flows"][0]
        self.assertEqual(f["protoNum"], 17)
        self.assertEqual((f["srcPort"], f["dstPort"]), (51234, 443))

    def test_ipv6_content_fragment_header_walked(self):
        frag = _u8(6) + _u8(0) + b"\x00\x00" + _u32(1)
        pkt = self._v6("2001:db8::1", "2001:db8::2", 44, frag,
                       self._tcp(51234, 443))
        f = sflow.parse_datagram(
            _datagram([_expanded_sample([_hdr_element(12, 90, 0, pkt)])])
        )["flows"][0]
        self.assertEqual(f["protoNum"], 6)
        self.assertEqual((f["srcPort"], f["dstPort"]), (51234, 443))

    def test_ipv6_content_truncated_ext_no_crash(self):
        # hopopt claiming a huge length (deep header cut off by strip):
        # addresses still decode, ext walk stops, no exception
        hopopt = _u8(17) + _u8(255) + b"\x00" * 6
        pkt = self._v6("2001:db8::1", "2001:db8::2", 0, hopopt,
                       self._tcp(51234, 443))
        f = sflow.parse_datagram(
            _datagram([_expanded_sample([_hdr_element(12, 90, 40, pkt[:60])])])
        )["flows"][0]
        self.assertEqual(f["srcAddr"], "2001:db8::1")
        self.assertEqual(f["dstAddr"], "2001:db8::2")
        self.assertEqual(f["protoNum"], 0)

    def test_short_content_header_still_emits_flow(self):
        # hlen shorter than an IP header: flow must still be emitted with
        # frameLen intact, just without L3 detail
        f = sflow.parse_datagram(
            _datagram([_expanded_sample([_hdr_element(11, 128, 0, b"\x45\x00" + b"\x00" * 8)])])
        )["flows"][0]
        self.assertEqual(f["frameLen"], 128)
        self.assertIsNone(f["srcAddr"])
        self.assertIsNone(f["dstAddr"])

    def test_ethernet_vlan_id_decoded(self):
        # 802.1Q frame: VID lives in the TCI at off, not the inner ethertype
        ip = self._udp4("10.1.1.1", "10.1.1.2", 1234, 5678)
        frame = (b"\x01\x02\x03\x04\x05\x06" + b"\x0a\x0b\x0c\x0d\x0e\x0f"
                 + struct.pack("!HH", 0x8100, 120) + struct.pack("!H", 0x0800)
                 + ip)
        f = sflow.parse_datagram(
            _datagram([_expanded_sample([_hdr_element(1, 100, 0, frame)])])
        )["flows"][0]
        self.assertEqual(f["vlanIn"], 120)
        self.assertEqual(f["srcAddr"], "10.1.1.1")
        self.assertEqual((f["srcPort"], f["dstPort"]), (1234, 5678))


class SFlowMalformed(unittest.TestCase):
    def test_bad_version_raises(self):
        with self.assertRaises(sflow.SFlowParseError):
            sflow.parse_datagram(struct.pack("!I", 4) + b"\x00" * 40)

    def test_truncated_datagram_raises(self):
        good = next(udp_packets(PCAP))
        with self.assertRaises(sflow.SFlowParseError):
            sflow.parse_datagram(good[: len(good) // 2])

    def test_empty_payload_raises(self):
        with self.assertRaises(sflow.SFlowParseError):
            sflow.parse_datagram(b"")

    def test_is_sflow_v5_heuristic(self):
        for p in udp_packets(PCAP):
            self.assertTrue(sflow.is_sflow_v5(p))
        self.assertFalse(sflow.is_sflow_v5(b"\x00" * 40))
        self.assertFalse(sflow.is_sflow_v5(b"hello"))


class NetFlowV5Synthetic(unittest.TestCase):
    """NetFlow v5 packet built to the same layout netflow_v5.py unpacks."""

    HEADER = struct.pack(
        "!HHIIIIBBH",
        5,           # version
        2,           # count
        12345,       # sys_uptime
        1700000000,  # unix_secs
        0,           # unix_nsecs
        42,          # flow_sequence
        0,           # engine_type
        0,           # engine_id
        1000,        # sampling_interval
    )

    @staticmethod
    def record(src, dst, proto, sport, dport, pkts, octets, in_if, out_if,
               src_as, dst_as, flags, tos, src_mask, dst_mask):
        return struct.pack(
            "!IIIHHIIIIHHxBBBHHBBxx",
            int.from_bytes(src, "big"), int.from_bytes(dst, "big"),
            int.from_bytes(dst, "big"),  # nexthop
            in_if, out_if,
            pkts, octets,
            100, 200,                  # first/last switched
            sport, dport,
            flags, proto, tos,
            src_as, dst_as,
            src_mask, dst_mask,
        )

    def build(self):
        r1 = self.record(b"\x01\x02\x03\x04", b"\x05\x06\x07\x08",
                         6, 1234, 443, 10, 5000, 3, 4, 64512, 13335, 0x12,
                         0, 24, 32)
        r2 = self.record(b"\x0a\x00\x00\x01", b"\x0a\x00\x00\x02",
                         17, 5353, 53, 2, 120, 1, 2, 0, 0, 0, 0, 8, 8)
        return self.HEADER + r1 + r2

    def test_parses_two_records(self):
        pkt = netflow_v5.parse_packet(self.build())
        self.assertEqual(pkt["header"]["version"], 5)
        self.assertEqual(pkt["header"]["count"], 2)
        self.assertEqual(pkt["header"]["sampling_interval"], 1000)
        self.assertEqual(len(pkt["flows"]), 2)

    def test_fields_match_input(self):
        f1 = netflow_v5.parse_packet(self.build())["flows"][0]
        self.assertEqual(f1["IPV4_SRC_ADDR"], 0x01020304)
        self.assertEqual(f1["IPV4_DST_ADDR"], 0x05060708)
        self.assertEqual(f1["PROTO"], 6)
        self.assertEqual(f1["SRC_PORT"], 1234)
        self.assertEqual(f1["DST_PORT"], 443)
        self.assertEqual(f1["IN_PACKETS"], 10)
        self.assertEqual(f1["IN_OCTETS"], 5000)
        self.assertEqual(f1["INPUT"], 3)
        self.assertEqual(f1["OUTPUT"], 4)
        self.assertEqual(f1["SRC_AS"], 64512)
        self.assertEqual(f1["DST_AS"], 13335)
        self.assertEqual(f1["TCP_FLAGS"], 0x12)

    def test_rejects_bad_version(self):
        bad = b"\x00\x09" + self.build()[2:]
        with self.assertRaises(netflow_v5.NetFlowParseError):
            netflow_v5.parse_packet(bad)

    def test_rejects_truncated(self):
        with self.assertRaises(netflow_v5.NetFlowParseError):
            netflow_v5.parse_packet(self.build()[:40])


class SFlowRouterGatewayElements(unittest.TestCase):
    """Issue #15: SFLFLOW_EX_ROUTER (1002) and SFLFLOW_EX_GATEWAY (1003)
    carry the forwarding next hop. VyOS/psample never emits them (hence
    the empty nextHop report), so synthetic datagrams — element layout
    per host-sflow sflow.h — lock the decode down."""

    @staticmethod
    def _hdr():
        # minimal Ethernet header element; frame bytes never decode to L3
        return _hdr_element(1, 100, 0, b"\x00" * 64)

    @staticmethod
    def _router_v4(ip, src_mask=24, dst_mask=32):
        body = _u32(1) + socket.inet_aton(ip) + _u32(src_mask) + _u32(dst_mask)
        return _flow_element(1002, body)

    @staticmethod
    def _router_v6(ip, src_mask=64, dst_mask=128):
        body = (_u32(2) + socket.inet_pton(socket.AF_INET6, ip)
                + _u32(src_mask) + _u32(dst_mask))
        return _flow_element(1002, body)

    @staticmethod
    def _gateway_v4(ip, my_as, src_as, src_peer, segs, comms, local_pref=0):
        body = (_u32(1) + socket.inet_aton(ip)
                + _u32(my_as) + _u32(src_as) + _u32(src_peer)
                + _u32(len(segs)))
        for seg_type, asns in segs:
            body += _u32(seg_type) + _u32(len(asns))
            body += b"".join(_u32(a) for a in asns)
        body += _u32(len(comms)) + b"".join(_u32(c) for c in comms)
        body += _u32(local_pref)
        return _flow_element(1003, body)

    def _flow(self, elements):
        flows = sflow.parse_datagram(
            _datagram([_expanded_sample(elements)]))["flows"]
        self.assertEqual(len(flows), 1)
        return flows[0]

    def test_router_v4_sets_next_hop_and_masks(self):
        f = self._flow([self._hdr(), self._router_v4("192.168.10.1")])
        self.assertEqual(f["nextHop"], "192.168.10.1")
        self.assertEqual((f["srcMask"], f["dstMask"]), (24, 32))

    def test_router_v6_sets_next_hop_and_masks(self):
        f = self._flow([self._hdr(), self._router_v6("2001:db8::1")])
        self.assertEqual(f["nextHop"], "2001:db8::1")
        self.assertEqual((f["srcMask"], f["dstMask"]), (64, 128))

    def test_gateway_v4_next_hop_and_as_numbers(self):
        f = self._flow([self._hdr(), self._gateway_v4(
            "10.10.0.1", 64512, 64510, 64511,
            [(1, [64512]), (2, [15169, 64513])], [0x1122, 0x3344],
            local_pref=200)])
        self.assertEqual(f["nextHop"], "10.10.0.1")
        self.assertEqual(f["srcAS"], 64510)
        self.assertEqual(f["dstAS"], 64513)  # last ASN of last segment

    def test_gateway_v6_minimal_length(self):
        body = (_u32(2) + socket.inet_pton(socket.AF_INET6, "2001:db8::9")
                + _u32(64512) + _u32(64510) + _u32(64511)  # my/src/src_peer AS
                + _u32(0) + _u32(0) + _u32(0))             # no segs/comms, lp
        f = self._flow([self._hdr(), _flow_element(1003, body)])
        self.assertEqual(f["nextHop"], "2001:db8::9")
        self.assertEqual(f["srcAS"], 64510)

    def test_router_element_without_header_emits_no_flow(self):
        # no captured header -> no flow record (matches record-splitting
        # semantics for bare switch/router elements)
        flows = sflow.parse_datagram(
            _datagram([_expanded_sample([self._router_v4("10.0.0.1")])])
        )["flows"]
        self.assertEqual(flows, [])

    def test_legacy_router_length_decodes_as_ip_element(self):
        # RFC3176-era senders put a bare 21-byte IPv4 header element at
        # format 1002; it must keep decoding as a header, not a router
        body = (_u32(17) + socket.inet_aton("10.1.1.1")
                + socket.inet_aton("10.1.1.2") + _u32(0) + b"\x00" * 5)
        f = self._flow([_flow_element(1002, body)])
        self.assertEqual(f["srcAddr"], "10.1.1.1")
        self.assertEqual(f["dstAddr"], "10.1.1.2")
        self.assertEqual(f["protoNum"], 17)
        self.assertIsNone(f["nextHop"])

    def test_legacy_gateway_length_decodes_as_v6_ip_element(self):
        body = (_u32(0) + socket.inet_pton(socket.AF_INET6, "2001:db8::a")
                + socket.inet_pton(socket.AF_INET6, "2001:db8::b")
                + _u32(0) + _u32(17) + _u32(64) + b"\x00" * 10)
        f = self._flow([_flow_element(1003, body)])
        self.assertEqual(f["srcAddr"], "2001:db8::a")
        self.assertEqual(f["dstAddr"], "2001:db8::b")
        self.assertEqual(f["protoNum"], 17)
        self.assertIsNone(f["nextHop"])

    def test_switch_element_sets_vlans(self):
        body = _u32(120) + _u32(0) + _u32(200) + _u32(0)
        f = self._flow([self._hdr(), _flow_element(1001, body)])
        self.assertEqual(f["vlanIn"], 120)
        self.assertEqual(f["vlanOut"], 200)
        self.assertIsNone(f["nextHop"])

    def test_draft_switch_at_format_two(self):
        # old drafts number the switch element 2; 16-byte body separates
        # it from the current 24-byte ethernet element
        body = _u32(120) + _u32(0) + _u32(200) + _u32(0)
        f = self._flow([self._hdr(), _flow_element(2, body)])
        self.assertEqual(f["vlanIn"], 120)
        self.assertEqual(f["vlanOut"], 200)

    def test_current_ethernet_element_decorates_flow(self):
        body = (_u32(1500)
                + bytes.fromhex("0a0b0c0d0e0f") + b"\x00\x00"
                + bytes.fromhex("010203040506") + b"\x00\x00"
                + _u32(0x0800))
        f = self._flow([self._hdr(), _flow_element(2, body)])
        self.assertEqual(f["srcMAC"], "0a:0b:0c:0d:0e:0f")
        self.assertEqual(f["dstMAC"], "01:02:03:04:05:06")
        self.assertEqual(f["frameLen"], 1500)

    def test_current_ipv4_content_element(self):
        body = (_u32(64) + _u32(17) + socket.inet_aton("10.2.2.2")
                + socket.inet_aton("10.2.2.3") + _u32(1234) + _u32(5678)
                + _u32(0) + _u32(0))
        f = self._flow([_flow_element(3, body)])
        self.assertEqual(f["srcAddr"], "10.2.2.2")
        self.assertEqual(f["dstAddr"], "10.2.2.3")
        self.assertEqual(f["protoNum"], 17)
        self.assertEqual((f["srcPort"], f["dstPort"]), (1234, 5678))

    def test_current_ipv6_content_element(self):
        body = (_u32(64) + _u32(6)
                + socket.inet_pton(socket.AF_INET6, "2001:db8::c")
                + socket.inet_pton(socket.AF_INET6, "2001:db8::d")
                + _u32(1234) + _u32(5678) + _u32(0x12) + _u32(0))
        f = self._flow([_flow_element(4, body)])
        self.assertEqual(f["srcAddr"], "2001:db8::c")
        self.assertEqual(f["dstAddr"], "2001:db8::d")
        self.assertEqual(f["protoNum"], 6)
        self.assertEqual(f["tcpFlags"], 0x12)


if __name__ == "__main__":
    unittest.main()
