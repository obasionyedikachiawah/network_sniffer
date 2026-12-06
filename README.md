# Python Network Sniffer Using Scapy

## Project Overview
This project is a Python-based network sniffer developed
using the Scapy library. It captures and displays network
packets for educational and cybersecurity purposes.

## Objectives
- Understand network packet sniffing.
- Learn packet capture using Python.
- Understand TCP, UDP, ICMP and DNS.
- Practise basic network traffic analysis.

## Tools and Technologies
- Python 3
- Scapy
- Npcap
- Windows 11
- Visual Studio Code

## Installation Instructions

1. Install Python 3.
2. Install Npcap from https://npcap.com/
3. Install Scapy:

   pip install scapy

## How to Execute the Program

1. Open the project folder in VS Code.
2. Open the terminal.
3. Run:

   python network_sniffer.py

4. Generate network traffic by visiting a website.
5. Observe the captured packets.

## Sample Output

Example:

Capturing packets...

IP / TCP 192.168.1.5 > 142.250.190.14

IP / UDP 192.168.1.5 > 8.8.8.8

Actual output depends on network activity.

## Testing and Results

The application was tested by generating network
traffic and observing captured packets.

The test demonstrated packet capture and basic
network traffic monitoring.

## Ethical Considerations and Limitations

- Only capture traffic with proper authorization.
- Respect users' privacy.
- Do not intercept confidential communications.
- Encrypted traffic content cannot normally be
  read directly.
- The application provides basic packet capture,
 not advanced threat detection.

## Conclusion

This project provided practical experience in
Python programming, Scapy and network analysis.