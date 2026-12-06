"""Console display for packet summaries and detailed packet inspection."""
from datetime import datetime


def format_time(epoch):
    return datetime.fromtimestamp(epoch).strftime("%H:%M:%S.%f")[:-3]


def show_summary(packets):
    if not packets:
        print("No packets match.")
        return
    print("\nNo.  Time              Source              Destination          Protocol  Ports          Length")
    print("-" * 100)
    for p in packets:
        ports = "-"
        if p.get("source_port") is not None:
            ports = f'{p["source_port"]} -> {p["destination_port"]}'
        print(f'{p["number"]:<4} {format_time(p["timestamp"]):<17} '
              f'{p["source_ip"]:<19} {p["destination_ip"]:<19} '
              f'{p["protocol"]:<8} {ports:<14} {p["captured_length"]}')


def show_detail(p):
    print(f"\nPacket #{p['number']}")
    print(f"Time: {format_time(p['timestamp'])}")
    print(f"Captured Packet Length: {p['captured_length']} bytes")
    print("\nIPv4 Header")
    print("-" * 36)
    for label, key, suffix in [
        ("Version", "ip_version", ""), ("Header Length", "ip_header_length", " bytes"),
        ("Total Length", "ip_total_length", " bytes"), ("TTL", "ttl", ""),
        ("Protocol", "protocol", ""), ("Header Checksum", "ip_checksum", ""),
        ("Source IP", "source_ip", ""), ("Destination IP", "destination_ip", "")]:
        value = p[key]
        if key == "ip_checksum":
            value = f"0x{value:04X}"
        print(f"{label:<20}: {value}{suffix}")

    t = p.get("transport") or {}
    if p["protocol_number"] in (6, 17):
        print(f"\n{p['protocol']} Header")
        print("-" * 36)
        if "error" in t or "note" in t:
            print(t.get("error", t.get("note")))
        else:
            for key, label in [("source_port", "Source Port"), ("destination_port", "Destination Port")]:
                print(f"{label:<20}: {t[key]}")
            if p["protocol_number"] == 6:
                print(f"Sequence Number       : {t['sequence_number']}")
                print(f"Acknowledgment Number : {t['acknowledgment_number']}")
                print(f"Header Length         : {t['header_length']} bytes")
                print(f"Flags                : {', '.join(t['flags']) or 'None'}")
                print(f"Window Size           : {t['window_size']}")
                print(f"Checksum              : 0x{t['checksum']:04X}")
                print(f"Payload Length        : {len(p['payload'])} bytes")
            else:
                print(f"Length                : {t['length']} bytes")
                print(f"Checksum              : 0x{t['checksum']:04X}")
                print(f"Payload Length        : {len(p['payload'])} bytes")

    payload = p.get("payload", b"")
    print("\nPayload")
    print("-" * 36)
    if not payload:
        print("(Empty payload)")
    else:
        print("Hex:")
        print(" ".join(f"{byte:02X}" for byte in payload[:256]))
        if len(payload) > 256:
            print(f"... ({len(payload) - 256} more bytes)")
        print("Text:")
        print(payload[:256].decode("utf-8", errors="replace"))
