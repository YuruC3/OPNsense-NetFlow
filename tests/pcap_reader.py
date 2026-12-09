"""Minimal libpcap reader: yields (udp_src, udp_dst, payload) for every
UDP packet in a pcap file. Stdlib only; handles the common linktypes
(1=EN10MB, 113=Linux SLL, 276=SLL2)."""
import struct


def udp_packets(path):
    with open(path, "rb") as f:
        glob = f.read(24)
        magic = glob[:4]
        if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
            endian = "<"
        elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
            endian = ">"
        else:
            raise ValueError(f"not a pcap file: {path}")
        network = struct.unpack(endian + "I", glob[20:24])[0]

        while True:
            ph = f.read(16)
            if len(ph) < 16:
                return
            _ts_s, _ts_u, caplen, _wirelen = struct.unpack(endian + "IIII", ph)
            data = f.read(caplen)
            if len(data) < caplen:
                return
            payload = _udp_payload(data, network)
            if payload:
                yield payload


def _udp_payload(frame, network):
    if network == 1:  # Ethernet
        if len(frame) < 14:
            return None
        eth_type = struct.unpack("!H", frame[12:14])[0]
        l3 = frame[14:]
        while eth_type in (0x8100, 0x88a8, 0x9100):  # VLAN stack
            eth_type = struct.unpack("!H", l3[2:4])[0]
            l3 = l3[4:]
    elif network == 113:  # Linux SLL
        if len(frame) < 16:
            return None
        eth_type = struct.unpack("!H", frame[14:16])[0]
        l3 = frame[16:]
    elif network == 276:  # Linux SLL2
        if len(frame) < 20:
            return None
        eth_type = struct.unpack("!H", frame[0:2])[0]
        l3 = frame[20:]
    else:
        return None

    if eth_type != 0x0800 or len(l3) < 20:
        return None
    ihl = (l3[0] & 0x0F) * 4
    if l3[9] != 17:  # protocol != UDP
        return None
    udp = l3[ihl:]
    if len(udp) < 8:
        return None
    return udp[8:]
