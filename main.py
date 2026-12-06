"""Mini Packet Analyzer - assignment CLI."""
import argparse
from capture import PacketCapture
from parser import parse_packet
from filters import filter_packets
from display import show_summary, show_detail


def get_args():
    parser = argparse.ArgumentParser(description="Capture and manually parse IPv4/TCP/UDP packets")
    parser.add_argument("--ip", default=None, help="Local IPv4 address to capture on (auto-detected by default)")
    parser.add_argument("--count", type=int, default=50, help="Maximum packets to capture (default: 50)")
    return parser.parse_args()


def main():
    args = get_args()
    capture = PacketCapture(args.ip)
    packets = []
    try:
        capture.start()
        while len(packets) < args.count:
            received = capture.receive()
            if received is None:
                continue
            raw, timestamp = received
            parsed = parse_packet(raw, len(packets) + 1, timestamp)
            if parsed is not None:
                packets.append(parsed)
                print(f"Captured packet #{parsed['number']} ({parsed['captured_length']} bytes)")
    except KeyboardInterrupt:
        print("\nCapture stopped by user.")
    except (OSError, RuntimeError) as exc:
        print(f"Capture error: {exc}")
        print("Tip: run PowerShell as Administrator. If auto-detection fails, specify --ip YOUR_LOCAL_IPV4.")
    finally:
        capture.stop()

    show_summary(packets)
    while packets:
        print("\nOptions: [number] inspect | f filter | q quit")
        choice = input("Select: ").strip()
        if choice.lower() == "q":
            break
        if choice.lower() == "f":
            protocol = input("Protocol (TCP/UDP/blank): ").strip() or None
            src_ip = input("Source IP (blank = any): ").strip() or None
            dst_ip = input("Destination IP (blank = any): ").strip() or None
            src_port_text = input("Source port (blank = any): ").strip()
            dst_port_text = input("Destination port (blank = any): ").strip()
            try:
                result = filter_packets(
                    packets, protocol, src_ip, dst_ip,
                    int(src_port_text) if src_port_text else None,
                    int(dst_port_text) if dst_port_text else None)
                show_summary(result)
            except ValueError:
                print("Ports must be integers.")
            continue
        try:
            number = int(choice)
            selected = next((p for p in packets if p["number"] == number), None)
            if selected:
                show_detail(selected)
            else:
                print("Packet number not found.")
        except ValueError:
            print("Enter a packet number, f, or q.")


if __name__ == "__main__":
    main()
