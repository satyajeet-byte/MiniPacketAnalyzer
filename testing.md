# ==========================================
# MINI PACKET ANALYZER - TESTING
# ==========================================

# 1. Check project files
dir

# 2. Check Python installation
python --version

# 3. Check network configuration
ipconfig

# 4. Generate network traffic
ping 8.8.8.8 -n 10

# 5. Generate DNS traffic
nslookup google.com

# 6. Capture 50 packets
python main.py --count 50

# 7. Capture 100 packets
python main.py --count 100

# 8. Capture using a manually specified IPv4 address
# Replace the example IP with your own IPv4 address
python main.py --ip 192.168.1.11 --count 50

## GUI checks

1. Run `python gui.py` and select Load demo. Expect 12 records: 4 TCP, 4 UDP, 4 other.
2. Apply TCP and destination port 443. Expect 4 records. Reset returns 12.
3. Select packet 1: TCP header and empty payload. Select packet 2: UDP header and demo payload.
4. Enter an invalid port or IP and apply; expect a validation error.
5. On Windows, open Administrator PowerShell, launch the GUI, set count to 10 and start capture on an authorized network. Verify numbering, timestamps and automatic completion.
6. Start another capture and stop early; verify retained records and that Start capture becomes available again. Close during capture to check cleanup.

Live Windows capture must be verified on a Windows machine; the demo does not exercise the raw socket.
