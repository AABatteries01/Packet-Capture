from collections import Counter
from datetime import datetime
from pathlib import Path

from scapy.all import (
    rdpcap,
    Ether,
    ARP,
    IP,
    IPv6,
    TCP,
    UDP,
    ICMP,
    DNS,
    DHCP,
    Raw
)


# Import TLS separately
from scapy.layers.tls.all import TLS, TLSClientHello

BASE_DIR = Path(__file__).resolve().parent.parent

capture_file = BASE_DIR / "data" / "captures" / "queen_cap.pcapng"

def identify_app_protocol(packet):

    if packet.haslayer(DHCP):
        return "DHCP"

    if packet.haslayer(DNS):
        return "DNS"

    if packet.haslayer(TLS):
        return "TLS/HTTPS"

    if packet.haslayer(TCP):
        if packet.haslayer(Raw):
            payload = packet[Raw].load
            if b"HTTP" in payload:
                return "HTTP"
            elif b"FTP" in payload:
                return "FTP"
            elif b"SMTP" in payload:
                return "SMTP"
            elif b"POP3" in payload:
                return "POP3"
            elif b"IMAP" in payload:
                return "IMAP"

    if packet.haslayer(UDP):
        if packet.haslayer(Raw):
            payload = packet[Raw].load
            if b"DNS" in payload:
                return "DNS"
            elif b"SNMP" in payload:
                return "SNMP"
            elif b"TFTP" in payload:
                return "TFTP"

    return "OTHER"

def extract_website(packet):

    website = None

    # Extract DNS queries
    if DNS in packet and packet[DNS].qd is not None:

        query = packet[DNS].qd.name

        if isinstance(query, bytes):
            website = query.decode(errors="ignore").rstrip(".")

    # Extract HTTP Host header
    if TCP in packet and Raw in packet:

        payload = packet[Raw].load

        # for header in [b"Host: ", b"host: "]:

        #     if header in payload:

        #         try:
        #             website = (
        #                 payload.split(header)[1]
        #                 .split(b"\r\n")[0]
        #                 .decode(errors="ignore")
        #             )
        #         except IndexError:
        #             pass

        # I forgot http headers are case insensitive so rewrote this 
        for line in payload.split(b"\r\n"):

            if line.lower().startswith(b"host:"):
                website = line.split(b":", 1)[1].strip().decode(errors="ignore")
                break

    # Extract TLS SNI
    if packet.haslayer(TLSClientHello):

        try:
            client_hello = packet[TLSClientHello]

            for extension in client_hello.ext:

                if hasattr(extension, "servernames"):

                    for server_name in extension.servernames:

                        if hasattr(server_name, "servername"):

                            website = server_name.servername

                            if isinstance(website, bytes):
                                website = website.decode(
                                    errors="ignore"
                                )

        except (AttributeError, TypeError):
            pass

    return website




def parse_packet(packet):

    timestamp = datetime.fromtimestamp(float(packet.time)).isoformat(timespec='milliseconds')

    packet_size = len(packet)

    src_mac = None
    dst_mac = None

    src_port = None
    dst_port = None

    tcp_flags = None
    dns_query = None

    transport_protocol = None

    if Ether in packet:
        src_mac = packet[Ether].src
        dst_mac = packet[Ether].dst

    if ARP in packet:
        return {
            "timestamp": timestamp,
            "network_protocol": "ARP",
            "transport_protocol": "N/A",
            "application_protocol": "ARP",
            "source_ip": packet[ARP].psrc,
            "destination_ip": packet[ARP].pdst,
            "source_port": None,
            "destination_port": None,
            "source_mac": src_mac,
            "destination_mac": dst_mac,
            "tcp_flags": None,
            "size": packet_size,
            "dns_query": None,
            "website": None
        }

    if IP in packet:
        ip_layer = packet[IP]
        nw_protocol = "IPv4"
    elif IPv6 in packet:
        ip_layer = packet[IPv6]
        nw_protocol = "IPv6"
    else:
        return None

    src_ip = ip_layer.src
    dst_ip = ip_layer.dst

    if TCP in packet:
        transport_protocol = "TCP"
        src_port = packet[TCP].sport
        dst_port = packet[TCP].dport
        tcp_flags = packet[TCP].flags
    elif UDP in packet:
        transport_protocol = "UDP"
        src_port = packet[UDP].sport
        dst_port = packet[UDP].dport
    elif ICMP in packet:
        transport_protocol = "ICMP"
    elif any(layer.__name__.startswith("ICMPv6") for layer in packet.layers()):
        transport_protocol = "ICMPv6"

    app_protocol = identify_app_protocol(packet)

    if DNS in packet and packet[DNS].qd is not None:
        dns_query = packet[DNS].qd.name

        if isinstance(dns_query, bytes):
            dns_query = dns_query.decode(errors='ignore')

    website = extract_website(packet)

    return {
        "timestamp": timestamp,
        "network_protocol": nw_protocol,
        "transport_protocol": transport_protocol,
        "application_protocol": app_protocol,
        "source_ip": src_ip,
        "destination_ip": dst_ip,
        "source_port": src_port,
        "destination_port": dst_port,
        "source_mac": src_mac,
        "destination_mac": dst_mac,
        "tcp_flags": tcp_flags,
        "size": packet_size,
        "dns_query": dns_query,
        "website": website
    }

def analyse_capture(file_path):

    web_mapping = {}

    protocol_counter = Counter()
    website_counter = Counter()
    ip_counter = Counter()

    file_path = Path(file_path)

    if not file_path.is_file():
        raise FileNotFoundError(
            f"Capture file not found: {file_path}"
        )

    packets = rdpcap(str(file_path))

    print("=" * 90)

    results = []

    for packet in packets:
        parsed_packet = parse_packet(packet)

        if parsed_packet:
            website = parsed_packet["website"]

            src_ip = parsed_packet["source_ip"]
            dst_ip = parsed_packet["destination_ip"]

            # Want to make sure only destination ip is the only mapped web for DNS traffic
            if website and parsed_packet["application_protocol"] in ["DNS", "HTTP", "TLS/HTTPS"]:
                web_mapping[dst_ip] = website

            if not website:
                if src_ip in web_mapping:
                    parsed_packet["website"] = web_mapping[src_ip]
                elif dst_ip in web_mapping:
                    parsed_packet["website"] = web_mapping[dst_ip]

            results.append(parsed_packet)
            protocol_counter[parsed_packet["application_protocol"]] += 1
            if parsed_packet["website"]:
                website_counter[parsed_packet["website"]] += 1

            ip_counter[parsed_packet["destination_ip"]] += 1

    for item in results:
        print(
            f'\n{item["timestamp"]}'
            f'\n{item["source_ip"]} -> {item["destination_ip"]}'
            f'\nNetwork: {item["network_protocol"]}'
            f'\nTransport: {item["transport_protocol"]}'
            f'\nApplication: {item["application_protocol"]}'
            f'\nPorts: {item["source_port"]} -> '
            f'{item["destination_port"]}'
            f'\nTCP flags: {item["tcp_flags"]}'
            f'\nSize: {item["size"]} bytes'
            f'\nDNS query: {item["dns_query"]}'
            f'\nWebsite: {item["website"]}'
        )

    print("\n" + "=" * 90)
    print("WEBSITE VISIT SUMMARY")
    print("=" * 90)

    if website_counter:

        for website, count in website_counter.most_common():

            print(f"{website:<45} {count} packets")

    else:

        print("No websites identified.")

    # APPLICATION PROTOCOL SUMMARY

    print("\n" + "=" * 90)
    print("APPLICATION PROTOCOL SUMMARY")
    print("=" * 90)

    for protocol, count in protocol_counter.most_common():

        print(f"{protocol:<30} {count} packets")

    # DESTINATION IP SUMMARY

    print("\n" + "=" * 90)
    print("DESTINATION IP SUMMARY")
    print("=" * 90)

    for ip, count in ip_counter.most_common(15):

        print(f"{ip:<30} {count} packets")

    # TOTAL SUMMARY

    print("\n" + "=" * 90)
    print("CAPTURE SUMMARY")
    print("=" * 90)

    print(f"Total packets analysed: {len(results)}")
    print(f"Unique websites identified: {len(website_counter)}")
    print(f"Unique destination IPs: {len(ip_counter)}")



if __name__ == "__main__":


    analyse_capture(str(capture_file))