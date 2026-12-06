from scapy.all import sniff, IP, TCP, UDP, ICMP, DNS, Raw 
from datetime import datetime
import csv
import os

# project: codeAlpha Basic Network sniffer

CSV_FILE = "captured_packets.csv"
packet_count = 0

def get_protocol(packet):
    if packet.haslayer(TCP):
        return "TCP"
    elif packet.haslayer(UDP):
        return "UDP"
    elif packet.haslayer(ICMP):
        return "ICMP"
    elif packet.haslayer(DNS):
        return "DNS"
    else:
        return "Other"

def process_packet(packet):
    global packet_count

    if not packet.haslayer(IP):
        return 
    
    packet_count += 1

    

    source_ip = packet[IP].src
    destination_ip = packet[IP].dst
    protocol = get_protocol(packet)
    packet_size = len(packet)

    source_port = "-"
    destination_port = "-"

    if packet.haslayer(TCP):
        source_port = packet[TCP].sport
        destination_port = packet[TCP].dport
    elif packet.haslayer(UDP):
        source_port = packet[UDP].sport
        destination_port = packet[UDP].dport

        #preview only a small part of the payload.
        #do not collect passwords or sensitive data.

    payload_preview = "-"

    if packet.haslayer(Raw):
        payload_preview = packet[Raw].load[:32].hex()  # Preview first 32 bytes of payload

    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    print("\n" + "=" * 50)
    print("         CODEALPHA NETWORK SNIFFER")
    print("=" * 50)

    print(f"Packet Number: {packet_count}")
    print(f"Timestamp: {timestamp}")
    print(f"Source IP: {source_ip}")
    print(f"Destination IP: {destination_ip}")
    print(f"Protocol: {protocol}")
    print(f"Source Port: {source_port}")
    print(f"Destination Port: {destination_port}")
    print(f"Packet Size: {packet_size} bytes")
    print(f"Payload Preview: {payload_preview}")

    file_exists = os.path.isfile(CSV_FILE)
    with open(CSV_FILE, "a", newline="") as file:
        writer = csv.writer(file)
        if not file_exists:
            writer.writerow(["Packet Number", "Timestamp", "Source IP", "Destination IP", "Protocol", "Source Port", "Destination Port", "Packet Size", "Payload Preview"])
        writer.writerow([packet_count, timestamp, source_ip, destination_ip, protocol, source_port, destination_port, packet_size, payload_preview])

    def start_sniffer():
        print("=" * 50)
        print("         CODEALPHA NETWORK SNIFFER")
        print("=" * 50)
        print("starting packet capture.....")
        print("Press CTRL + C to stop capturing packets.")
        print("only capture traffic you are authorized to monitor.")

        try:
            sniff(
                filter="ip",
                prn=process_packet,
                store=False
            )
        except KeyboardInterrupt:
            print("\npacket capture stopped.")
        except Exception as error:
            print(f"\nError: {error}")
            print("Try running VS Code as Administrator.")
            print("Also check that Npcap is installed.")

        finally:
            print(f"\nTotal Packets Captured: {packet_count}")
            print(f"Packet report: {CSV_FILE}")

    if __name__ == "__main__":
        start_sniffer()