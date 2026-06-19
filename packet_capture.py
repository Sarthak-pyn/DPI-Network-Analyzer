from scapy.all import IP, TCP, UDP, ICMP, DNS, DNSQR
from collections import defaultdict

# Packet Counters
tcp_count = 0
udp_count = 0
icmp_count = 0

# Source IP Statistics
source_ips = defaultdict(int)
#destination IP statistics
destination_ips = defaultdict(int)


def log_packet(message):
    with open("logs/traffic_log.txt", "a") as file:
        file.write(message + "\n")


def get_service(port):

    services = {
        80: "HTTP",
        443: "HTTPS",
        53: "DNS",
        22: "SSH",
        25: "SMTP",
        110: "POP3",
        143: "IMAP",
        5222: "XMPP"
    }

    return services.get(port, "UNKNOWN")


def capture_packet(packet):

    global tcp_count
    global udp_count
    global icmp_count

    if IP in packet:

        src_ip = packet[IP].src
        dst_ip = packet[IP].dst

        # Count Source IPs
        source_ips[src_ip] += 1
        destination_ips[dst_ip] += 1
        
        # DNS Query Detection
        if packet.haslayer(DNSQR) and packet[DNS].qr == 0:
            try:
                domain = packet[DNSQR].qname.decode()

                message = f"DNS QUERY DETECTED: {domain}"

                print("\n" + message)
                log_packet(message)

            except Exception:
                pass

        # TCP
        if packet.haslayer(TCP):

            tcp_count += 1

            service = get_service(packet[TCP].dport)

            if service == "UNKNOWN":
                service = get_service(packet[TCP].sport)

            message = (
                f"TCP | "
                f"{src_ip}:{packet[TCP].sport} -> "
                f"{dst_ip}:{packet[TCP].dport} "
                f"({service})"
            )

            print(message)
            log_packet(message)

        # UDP
        elif packet.haslayer(UDP):

            udp_count += 1

            service = get_service(packet[UDP].dport)

            if service == "UNKNOWN":
                service = get_service(packet[UDP].sport)

            message = (
                f"UDP | "
                f"{src_ip}:{packet[UDP].sport} -> "
                f"{dst_ip}:{packet[UDP].dport} "
                f"({service})"
            )

            print(message)
            log_packet(message)

        # ICMP
        elif packet.haslayer(ICMP):

            icmp_count += 1

            message = f"ICMP | {src_ip} -> {dst_ip}"

            print(message)
            log_packet(message)


def show_statistics():

    print("\n========== TRAFFIC SUMMARY ==========")

    print(f"TCP Packets : {tcp_count}")
    print(f"UDP Packets : {udp_count}")
    print(f"ICMP Packets: {icmp_count}")

    print("====================================")


def show_top_talkers():

    print("\n========== TOP SOURCE IPS ==========\n")

    sorted_ips = sorted(
        source_ips.items(),
        key=lambda item: item[1],
        reverse=True
    )

    for ip, count in sorted_ips[:5]:
        print(f"{ip:<20} : {count}")

    print("\n====================================")

def show_top_destinations():

    print("\n========== TOP DESTINATION IPS ==========\n")

    sorted_ips = sorted(
        destination_ips.items(),
        key=lambda item: item[1],
        reverse=True
    )

    for ip, count in sorted_ips[:5]:
        print(f"{ip:<20} : {count}")

    print("\n========================================")    