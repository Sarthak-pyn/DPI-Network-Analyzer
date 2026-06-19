from scapy.all import sniff

from packet_capture import (
    capture_packet,
    show_statistics,
    show_top_talkers,
    show_top_destinations
)

# Clear previous logs
open("logs/traffic_log.txt", "w").close()

print("Starting Packet Analyzer...\n")

sniff(
    prn=capture_packet,
    count=20,
    store=False
)

show_statistics()
show_top_talkers()
show_top_destinations()