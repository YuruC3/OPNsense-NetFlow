"""Parser tests for the sFlow v5 and NetFlow v5 decoders.

Run: python3 -m unittest discover -s tests -v
Fixtures: NOZOMI sFlow capture (25 real datagrams from VyOS 2026.03,
sent by hsflowd: agent 127.0.0.1 [agent-interface lo], ds eth2 ifIndex 4,
sampling rate 1000, extended flow samples format 3).
"""
import os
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


if __name__ == "__main__":
    unittest.main()
