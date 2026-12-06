"""Manual IPv4, TCP and UDP parsing for Mini Packet Analyzer."""
import socket
import struct

IP_PROTOCOLS = {1: "ICMP", 6: "TCP", 17: "UDP"}
TCP_FLAGS = [(0x01, "FIN"), (0x02, "SYN"), (0x04, "RST"),
             (0x08, "PSH"), (0x10, "ACK"), (0x20, "URG"),
             (0x40, "ECE"), (0x80, "CWR"), (0x100, "NS")]


def parse_packet(raw, number, timestamp):
    """Return parsed packet dictionary; malformed/truncated packets return None."""
    if len(raw) < 20:
        return None
    first = raw[0]
    version = first >> 4
    ip_header_length = (first & 0x0F) * 4
    if version != 4 or ip_header_length < 20 or len(raw) < ip_header_length:
        return None

    # IPv4 fields are read from their byte offsets; ! means network byte order.
    total_length = struct.unpack_from("!H", raw, 2)[0]
    ttl = raw[8]
    protocol_number = raw[9]
    ip_checksum = struct.unpack_from("!H", raw, 10)[0]
    source_ip = socket.inet_ntoa(raw[12:16])
    destination_ip = socket.inet_ntoa(raw[16:20])

    # Clamp to bytes actually received. IP total length may exceed captured length.
    packet_end = min(len(raw), total_length) if total_length >= ip_header_length else len(raw)
    ip_payload = raw[ip_header_length:packet_end]
    result = {
        "number": number, "timestamp": timestamp, "captured_length": len(raw),
        "ip_version": version, "ip_header_length": ip_header_length,
        "ip_total_length": total_length, "ttl": ttl,
        "protocol_number": protocol_number,
        "protocol": IP_PROTOCOLS.get(protocol_number, f"Other ({protocol_number})"),
        "ip_checksum": ip_checksum, "source_ip": source_ip,
        "destination_ip": destination_ip, "source_port": None,
        "destination_port": None, "transport": None, "payload": b"",
        "raw": raw,
    }

    # Fragmented IPv4 packets may not contain a transport header in this fragment.
    fragment_field = struct.unpack_from("!H", raw, 6)[0]
    fragment_offset = fragment_field & 0x1FFF
    if fragment_offset != 0:
        result["transport"] = {"note": "Non-initial IPv4 fragment; transport header unavailable"}
        result["payload"] = ip_payload
        return result

    if protocol_number == 6:  # TCP: minimum header is 20 bytes
        if len(ip_payload) < 20:
            result["transport"] = {"error": "Truncated TCP header"}
            return result
        src, dst, seq, ack = struct.unpack_from("!HHII", ip_payload, 0)
        offset_flags = struct.unpack_from("!H", ip_payload, 12)[0]
        tcp_header_length = ((offset_flags >> 12) & 0xF) * 4
        flags_bits = offset_flags & 0x1FF
        window, checksum, urgent = struct.unpack_from("!HHH", ip_payload, 14)
        if tcp_header_length < 20 or tcp_header_length > len(ip_payload):
            result["transport"] = {"error": "Invalid or truncated TCP header length"}
            return result
        flags = [name for bit, name in TCP_FLAGS if flags_bits & bit]
        result.update(source_port=src, destination_port=dst)
        result["transport"] = {
            "source_port": src, "destination_port": dst,
            "sequence_number": seq, "acknowledgment_number": ack,
            "header_length": tcp_header_length, "flags": flags,
            "window_size": window, "checksum": checksum,
            "urgent_pointer": urgent,
        }
        result["payload"] = ip_payload[tcp_header_length:]

    elif protocol_number == 17:  # UDP: fixed 8-byte header
        if len(ip_payload) < 8:
            result["transport"] = {"error": "Truncated UDP header"}
            return result
        src, dst, udp_length, udp_checksum = struct.unpack_from("!HHHH", ip_payload, 0)
        if udp_length < 8:
            result["transport"] = {"error": "Invalid UDP length"}
            return result
        udp_end = min(len(ip_payload), udp_length)
        result.update(source_port=src, destination_port=dst)
        result["transport"] = {
            "source_port": src, "destination_port": dst,
            "length": udp_length, "checksum": udp_checksum,
        }
        result["payload"] = ip_payload[8:udp_end]
    else:
        result["payload"] = ip_payload

    return result
