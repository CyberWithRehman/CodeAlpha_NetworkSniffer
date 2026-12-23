# Basic Network Sniffer

CodeAlpha Cyber Security Internship — Task 1

A Python program that captures network traffic packets with Scapy and
displays useful information for each packet: source IP, destination IP,
protocol (TCP / UDP / ICMP), source and destination ports, and a short
payload preview. It helps to understand how data flows through a network
and how protocols structure that data.

> Use only on your own computer / lab network, or a network you have
> written permission to monitor.

## Requirements

- Python 3
- Scapy: `pip install scapy`
- Windows only: [Npcap](https://npcap.com/) (needed for packet capture)

## Usage

Show the output format with synthetic sample packets (no capture):

```
python network_sniffer.py --demo
```

Capture packets (run as Administrator on Windows, or with `sudo` on Linux):

```
python network_sniffer.py
python network_sniffer.py -c 20
python network_sniffer.py -f "tcp port 443"
python network_sniffer.py --log capture.log
```

Press `Ctrl+C` to stop capturing.

## Example Output

```
[1] 192.168.1.10 -> 192.168.1.1  ICMP
    Payload: ping request  [12 bytes]
[2] 192.168.1.10 -> 142.250.72.14  TCP  52341 -> 443
    Payload: ... encrypted TLS data  [22 bytes]
[3] 192.168.1.10 -> 8.8.8.8  UDP  53120 -> 53
    Payload: DNS query: example.com  [22 bytes]
```

## How It Works

1. Scapy's `sniff()` captures packets from the network interface.
2. For each IP packet, the program reads the source and destination IP
   addresses and the protocol number, mapping it to TCP, UDP or ICMP.
3. For TCP/UDP packets it also reads the source and destination ports.
4. The payload (if any) is shown as a short readable preview with its
   size in bytes. Encrypted traffic (for example HTTPS) stays unreadable,
   which is exactly why encryption matters.
5. Optionally, every packet line is also saved to a log file.

## What I Learned

- How IP packets carry source/destination addresses and a protocol field.
- How TCP and UDP add port numbers to identify applications.
- How ICMP is used for diagnostics such as ping.
- Why payloads of encrypted protocols cannot be read by a sniffer.

## Author

Abdul Rehman — BS IT graduate | Network Security | CCNA & MCSA training
completed, CEH in progress

- LinkedIn: https://www.linkedin.com/in/abdulrehman122/
- GitHub: https://github.com/CyberWithRehman
