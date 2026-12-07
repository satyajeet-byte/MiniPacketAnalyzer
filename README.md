# Mini Packet Analyzer

A desktop and command-line IPv4 packet analyzer written in Python. It captures raw IPv4 packets on the local machine, manually parses IPv4/TCP/UDP headers, prints a packet summary, and lets the user inspect packets or apply filters.

> **Platform note:** The current capture implementation uses Windows raw sockets. Run PowerShell **as Administrator**. Windows raw sockets have capture limitations (particularly outbound traffic), so this is an educational analyzer rather than a full Wireshark replacement.

## Features

- Automatically detects a local IPv4 address (or accepts one explicitly).
- Captures a configurable number of IPv4 packets.
- Assigns packet numbers and capture timestamps.
- Displays source/destination IP, protocol, ports, and packet length.
- Manually parses IPv4, TCP, and UDP headers using Python byte operations and `struct`.
- Inspects individual packets, including header fields and payload (hexadecimal/text view).
- Filters captured packets by protocol, source/destination IP, and source/destination port.

## Project structure

```text
MiniPacketAnalyzer/
├── gui.py           # Desktop interface
├── main.py          # CLI entry point and user interaction
├── capture.py       # Raw socket capture and local IPv4 detection
├── parser.py        # Manual IPv4, TCP, and UDP parsing
├── filters.py       # Filtering captured packet records
├── display.py       # Packet summary and detail formatting
├── requirements.txt # Dependency list
└── README.md        # Documentation
```

## Requirements

- Windows 10/11
- Python 3.10 or newer recommended
- Administrator privileges for live packet capture
- No third-party Python packages are required; the implementation uses the standard library.

To run the Mini Packet Analyzer locally, follow the steps below:

### Prerequisites

- Make sure you have **Python 3.10 or newer** installed on your machine and added to PATH.
- **Windows 10/11** with **Administrator privileges** is required for live packet capture (demo mode works without administrator privileges).

### Installation
   Open **PowerShell as Administrator** and clone this repository to your local machine:

   ```powershell
   git clone [https://github.com/](https://github.com/)<satyajeet-byte>/MiniPacketAnalyzer.git
   cd MiniPacketAnalyzer
   ```

### Usage

#### Desktop Interface (GUI)

1. Run the desktop application locally:

   ```powershell
   python gui.py
   ```

2. The Mini Packet Analyzer window will open. Click **Start capture** to capture live IPv4 traffic, or **Load demo** to explore 12 synthetic packets without network access.

#### Command-Line Interface (CLI)

1. Run the CLI analyzer locally:

   ```powershell
   python main.py --count 50
   ```

2. After capture completes, enter a packet number to inspect its headers and payload, `f` to apply filters, or `q` to quit.
## Graphical interface

Launch from the project directory:

```powershell
python gui.py
```

The desktop interface uses Tkinter (included with standard Windows Python installations). No external packages are required. Use **Load demo** to explore 12 synthetic packets without administrator privileges or network access. Live capture requires Windows and an Administrator PowerShell session.

- Set the packet count (1–10,000), optionally enter a local IPv4 address, and select **Start capture**.
- Select **Stop** to end capture early. The packet table updates during capture.
- Select a row to inspect IPv4 and transport headers and hexadecimal/text payload using the original display function.
- Apply protocol, IP and port filters together; **Reset** restores all records.
- Starting a capture or loading the demo replaces the current session. Packets remain in memory only; there is no automatic export or upload.

The GUI calls the existing `PacketCapture`, `parse_packet`, `filter_packets`, `format_time` and `show_detail` functions. The original five Python modules are unchanged. The GUI has its own event-driven capture controller; the original CLI remains available independently.

On Linux/macOS the demo works when Tkinter and a graphical display are installed, but live capture remains Windows-only. Check Tkinter with `python -m tkinter`.

## Run (CLI)

Capture 50 packets using automatic local IPv4 detection:

```powershell
python main.py --count 50
```

Use the default capture count:

```powershell
python main.py
```

Specify an interface IPv4 address manually if automatic detection chooses the wrong interface:

```powershell
python main.py --ip 191.168.1.12 --count 50
```

Replace the example address with an IPv4 address assigned to the interface you want to capture on.

## Usage

After capture completes, the analyzer prints a packet table. At the interactive prompt:

| Input | Action |
|---|---|
| A packet number, e.g. `1` | Inspect that packet's parsed headers and payload |
| `f` | Open filter prompts |
| `q` | Quit |

### Packet inspection

Enter a packet number shown in the summary. The detail view includes the captured length, IPv4 fields, TCP or UDP fields (when applicable), payload length, and payload representation. TCP packets with no application data will report an empty payload; this is normal for ACK/control packets. Port 443 traffic is commonly encrypted, so payload bytes may not be readable text.

### Filtering

Enter `f`, then respond to the prompts. Leave a field blank to match any value.

- Protocol: `TCP`, `UDP`, or blank
- Source IP: IPv4 address or blank
- Destination IP: IPv4 address or blank
- Source port: port number or blank
- Destination port: port number or blank

Example: filter TCP traffic to destination port 443:

```text
Protocol (TCP/UDP/blank): TCP
Source IP (blank = any):
Destination IP (blank = any):
Source port (blank = any):
Destination port (blank = any): 443
```

The filter applies to the packets already captured; it does not restart capture.

## Program flow

```mermaid
flowchart LR
    subgraph Setup
        direction TB
        A([Start: main.py]) --> B[Parse CLI args &<br/>detect local IPv4]
        B --> C[capture.py:<br/>open raw socket]
    end

    subgraph Capture["Capture & Parse Loop"]
        direction TB
        D[Capture raw IPv4 bytes] --> E[parser.py:<br/>parse IPv4 header]
        E --> F{Protocol}
        F -->|TCP| G[Parse TCP]
        F -->|UDP| H[Parse UDP]
        F -->|Other| I[IP details only]
        G & H & I --> J[Store packet record]
        J --> K{Count reached<br/>or stopped?}
        K -->|No| D
    end

    subgraph Interact["Inspect & Filter"]
        direction TB
        L[display.py:<br/>show summary] --> M{Command}
        M -->|Packet #| N[Show details] --> M
        M -->|f| O[filters.py:<br/>apply criteria] --> L
        M -->|q| P([Exit])
    end

    C --> D
    K -->|Yes| L
```

## Module responsibilities

- **`main.py`**: parses arguments, coordinates capture, and runs the interactive menu.
- **`capture.py`**: detects a local IPv4 address and receives raw packets from the socket.
- **`parser.py`**: interprets raw bytes and manually extracts IPv4, TCP, and UDP header fields.
- **`filters.py`**: matches packet records against user-supplied criteria.
- **`display.py`**: formats packet summaries and detailed inspection output.

## Troubleshooting

### Permission or socket error
Run PowerShell as Administrator. Confirm that the selected IP is assigned to a local network interface:

```powershell
ipconfig
```

Then specify it with `--ip` if needed.

### No packets or unexpected interface
Automatic detection selects an address associated with the default route. On systems with VPNs, virtual adapters, or multiple network interfaces, specify the desired local IPv4 address manually.

### Capture limitations
- This version focuses on IPv4; IPv6 is not parsed.
- Windows raw-socket capture is restricted and may not show all outgoing packets.
- Fragmented IPv4 packets may not contain a transport header in every fragment.
- Encrypted application payloads (such as TLS) are not decoded.
- Captured packet availability depends on network activity.

## Safety and authorization

Capture only traffic on your own computer or a network you are authorized to monitor. Packet contents can contain private information.
