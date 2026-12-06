"""Packet filtering helpers."""


def filter_packets(packets, protocol=None, source_ip=None, destination_ip=None,
                  source_port=None, destination_port=None):
    protocol = protocol.upper() if protocol else None
    filtered = []
    for packet in packets:
        if protocol and packet.get("protocol", "").upper() != protocol:
            continue
        if source_ip and packet.get("source_ip") != source_ip:
            continue
        if destination_ip and packet.get("destination_ip") != destination_ip:
            continue
        if source_port is not None and packet.get("source_port") != source_port:
            continue
        if destination_port is not None and packet.get("destination_port") != destination_port:
            continue
        filtered.append(packet)
    return filtered
