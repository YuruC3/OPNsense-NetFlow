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


if __name__ == "__main__":
    unittest.main()
