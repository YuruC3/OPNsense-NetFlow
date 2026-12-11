"""Point-level tests: uniqueness and content of built InfluxDB points.

Regression guard for the storage-overwrite bug: without an explicit per-point
timestamp, InfluxDB stamps a whole write request with one ingestion time and
rows sharing tag set + field keys silently overwrite each other.
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "Docker", "Code"))

import INFLUXDB  # noqa: E402
import netflow_v5  # noqa: E402
sys.path.insert(0, os.path.join(os.path.dirname(__file__)))
from test_parsers import NetFlowV5Synthetic  # noqa: E402


class PointTimestampTests(unittest.TestCase):
    def _line_protocol_tail(self, point):
        return point.to_line_protocol().rsplit(" ", 1)[-1]

    def test_points_get_unique_timestamps(self):
        pkt = netflow_v5.parse_packet(NetFlowV5Synthetic().build())
        rec = INFLUXDB.netflow_v5_to_canonical(pkt["flows"][0], pkt["header"])
        times = {self._line_protocol_tail(
            INFLUXDB.point_from_data(INFLUXDB.record_to_point_data(rec)))
            for _ in range(50)}
        self.assertEqual(len(times), 50,
                         "points in one batch must not share a timestamp")

    def test_point_keeps_fields_and_tags(self):
        rec = {"srcAddr": "10.0.0.1", "dstAddr": "10.0.0.2", "nextHop": "",
               "inPackt": 5, "outPakt": 7, "srcPort": 1111, "dstPort": 443,
               "tcpFlags": 0, "tos": 0, "srcAS": 0, "dstAS": 13335,
               "srcMask": 0, "dstMask": 0, "protoNum": 17, "sampleRate": 1000,
               "source": "sflow"}
        data = INFLUXDB.record_to_point_data(rec)
        self.assertEqual(data["fields"]["sampleRate"], 1000)
        self.assertEqual(data["fields"]["dstAS"], 13335)
        self.assertIn(data["tags"]["proto"], ("UDP",))


class RouterTagTests(unittest.TestCase):
    """The ROUTER tag must identify the exporting router per datagram
    (sFlow agent-address from the header; NetFlow v5 UDP peer address),
    so a single router can be filtered in queries instead of every point
    sharing one static tag."""

    @staticmethod
    def _rec(**extra):
        rec = {"srcAddr": "10.0.0.1", "dstAddr": "10.0.0.2", "nextHop": "",
               "inPackt": 1, "outPakt": 1, "srcPort": 1, "dstPort": 2,
               "tcpFlags": 0, "tos": 0, "srcAS": 0, "dstAS": 0,
               "srcMask": 0, "dstMask": 0, "protoNum": 6}
        rec.update(extra)
        return rec

    def test_sflow_agent_ip_becomes_router_tag(self):
        data = INFLUXDB.record_to_point_data(self._rec(agentIP="203.0.113.9"))
        self.assertEqual(data["tags"]["ROUTER"], "203.0.113.9")

    def test_exporter_ip_used_when_no_agent(self):
        data = INFLUXDB.record_to_point_data(self._rec(exporterIP="203.0.113.5"))
        self.assertEqual(data["tags"]["ROUTER"], "203.0.113.5")

    def test_agent_ip_wins_over_exporter_ip(self):
        data = INFLUXDB.record_to_point_data(
            self._rec(agentIP="203.0.113.9", exporterIP="203.0.113.5"))
        self.assertEqual(data["tags"]["ROUTER"], "203.0.113.9")

    def test_env_router_tag_is_fallback(self):
        data = INFLUXDB.record_to_point_data(self._rec())
        self.assertEqual(data["tags"]["ROUTER"], INFLUXDB.ROUTER_TAG)

    def test_sflow_canonical_flow_keeps_agent_ip(self):
        rec = INFLUXDB.sflow_to_canonical(
            self._rec(agentIP="198.51.100.9", sampleRate=1000))
        data = INFLUXDB.record_to_point_data(rec)
        self.assertEqual(data["tags"]["ROUTER"], "198.51.100.9")

    def test_handle_stamps_netflow_peer_as_exporter(self):
        captured = []

        class FakeWriteApi:
            def write(self, bucket, org, record):
                captured.extend(record)

        stats = {"packets": 0, "records": 0, "parse_errors": 0,
                 "write_errors": 0, "datagrams_no_flows": 0}
        n = INFLUXDB._handle(NetFlowV5Synthetic().build(), "netflow_v5",
                             stats, FakeWriteApi(), "198.51.100.7")
        self.assertGreaterEqual(n, 1)
        self.assertEqual(len(captured), n)
        for p in captured:
            self.assertIn("ROUTER=198.51.100.7", p.to_line_protocol())


class IPTypeTests(unittest.TestCase):
    """*_Type fields classify addresses (internal-only traffic must be
    directly filterable). Empty/missing addresses — normal for sFlow
    switch records — must yield "NA", never an exception; the label set
    is always str so the InfluxDB field type is stable."""

    CASES = {
        "10.0.0.1": "RFC1918",
        "172.16.0.1": "RFC1918",
        "192.168.1.5": "RFC1918",
        "172.32.0.1": "Global",          # just outside 172.16/12
        "8.8.8.8": "Global",
        "2001:4860:4860::8888": "Global",
        "0.0.0.0": "Unspecified",        # v5 nextHop for direct routes
        "127.0.0.1": "Loopback",
        "169.254.1.1": "LinkLocal",
        "224.0.0.1": "Multicast",
        "198.51.100.7": "Reserved",      # TEST-NET-2, not RFC1918
        "fc00::1": "ULA",
        "fe80::1": "LinkLocal",
        "::1": "Loopback",
        "ff02::1": "Multicast",
        "::ffff:10.0.0.1": "IPv4Mapped",
        "2002:c000::": "6to4",
        "": "NA",
    }

    def test_classifier_labels(self):
        for addr, want in self.CASES.items():
            self.assertEqual(INFLUXDB._ip_classifier(addr), want, addr)

    def test_missing_or_garbage_address_is_na(self):
        for bad in (None, "", "not-an-ip"):
            self.assertEqual(INFLUXDB._ip_classifier(bad), "NA", repr(bad))
        rec = {"srcAddr": "10.0.0.1", "inPackt": 1, "outPakt": 1}
        fields = INFLUXDB.record_to_point_data(rec)["fields"]
        self.assertEqual(fields["dstAddrType"], "NA")
        self.assertEqual(fields["nextHopType"], "NA")
        self.assertEqual(fields["srcAddrType"], "RFC1918")

    def test_record_fields_are_consistent_strings(self):
        rec = {"srcAddr": "10.0.0.1", "dstAddr": "8.8.8.8",
               "nextHop": "10.255.0.1", "inPackt": 1, "outPakt": 1}
        fields = INFLUXDB.record_to_point_data(rec)["fields"]
        self.assertEqual(fields["srcAddrType"], "RFC1918")
        self.assertEqual(fields["dstAddrType"], "Global")
        self.assertEqual(fields["nextHopType"], "RFC1918")
        for key in ("srcAddrType", "dstAddrType", "nextHopType"):
            self.assertIsInstance(fields[key], str, key)


class NextHopFallbackTests(unittest.TestCase):
    """Issue #15: psample-based sFlow agents (VyOS) never emit the
    SFLFLOW_EX_ROUTER/_EX_GATEWAY elements, so the decoded nextHop is
    empty and nextHopType lands on NA. The exporting agent *is* the
    router that forwarded the sampled packet, so fall back to its
    address. A router/gateway element's nextHop wins; NetFlow v5 keeps
    its wire value untouched (0.0.0.0 for direct routes stays per #14)."""

    @staticmethod
    def _rec(**extra):
        rec = {"srcAddr": "10.0.0.1", "dstAddr": "10.0.0.2", "nextHop": "",
               "inPackt": 1, "outPakt": 1, "srcPort": 1, "dstPort": 2,
               "tcpFlags": 0, "tos": 0, "srcAS": 0, "dstAS": 0,
               "srcMask": 0, "dstMask": 0, "protoNum": 6}
        rec.update(extra)
        return rec

    def test_sflow_nexthop_falls_back_to_agent_ip(self):
        fields = INFLUXDB.record_to_point_data(
            self._rec(source="sflow", agentIP="192.168.10.1"))["fields"]
        self.assertEqual(fields["nextHop"], "192.168.10.1")
        self.assertEqual(fields["nextHopType"], "RFC1918")

    def test_decoded_router_element_wins_over_agent_ip(self):
        fields = INFLUXDB.record_to_point_data(
            self._rec(source="sflow", agentIP="192.168.10.1",
                      nextHop="203.0.113.7"))["fields"]
        self.assertEqual(fields["nextHop"], "203.0.113.7")
        self.assertEqual(fields["nextHopType"], "Reserved")

    def test_netflow_wire_nexthop_untouched(self):
        fields = INFLUXDB.record_to_point_data(
            self._rec(source="netflow", nextHop="0.0.0.0"))["fields"]
        self.assertEqual(fields["nextHop"], "0.0.0.0")
        self.assertEqual(fields["nextHopType"], "Unspecified")

    def test_sflow_without_agent_ip_stays_na(self):
        fields = INFLUXDB.record_to_point_data(
            self._rec(source="sflow"))["fields"]
        self.assertEqual(fields["nextHop"], "")
        self.assertEqual(fields["nextHopType"], "NA")


if __name__ == "__main__":
    unittest.main()
