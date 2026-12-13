from collections import Counter, defaultdict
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

    if DNS in packet and packet[DNS].qd is not None:

        query = packet[DNS].qd.name

        if isinstance(query, bytes):
            website = query.decode(errors="ignore").rstrip(".")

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
        return {
            "timestamp": timestamp,
            "network_protocol": "OTHER",
            "transport_protocol": "N/A",
            "application_protocol": "OTHER",
            "source_ip": None,
            "destination_ip": None,
            "source_port": None,
            "destination_port": None,
            "source_mac": src_mac,
            "destination_mac": dst_mac,
            "tcp_flags": None,
            "size": packet_size,
            "dns_query": None,
            "website": None
        }

    src_ip = ip_layer.src
    dst_ip = ip_layer.dst

    if TCP in packet:
        transport_protocol = "TCP"
        src_port = packet[TCP].sport
        dst_port = packet[TCP].dport
        tcp_flags = str(packet[TCP].flags)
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
    packets = rdpcap(file_path)

    results = []

    protocol_counter = Counter()
    website_counter = Counter()
    ip_counter = Counter()

    
    website_stats = defaultdict(lambda: {
        "packets": 0,
        "bytes": 0,
        "protocols": Counter(),
        "server_ips": Counter()
    })

    
    web_mapping = {}

    for packet in packets:
        data = parse_packet(packet)

        if data is None:
            continue

        source_ip = data.get("source_ip")
        destination_ip = data.get("destination_ip")
        website = data.get("website")
        protocol = data.get("application_protocol") or "Unknown"
        size = int(data.get("size") or len(packet))

        
        protocol_counter[protocol] += 1

        if source_ip:
            ip_counter[source_ip] += 1

        if destination_ip:
            ip_counter[destination_ip] += 1

        
        if website and destination_ip and protocol in ("HTTP", "HTTPS", "TLS"):
            web_mapping[destination_ip] = website

        
        if not website:
            website = (
                web_mapping.get(destination_ip)
                or web_mapping.get(source_ip)
            )

        
        data["website"] = website

        results.append(data)

      
        if website:
            website_counter[website] += 1

            stats = website_stats[website]
            stats["packets"] += 1
            stats["bytes"] += size
            stats["protocols"][protocol] += 1

            
            if destination_ip:
                stats["server_ips"][destination_ip] += 1

    
    serializable_website_stats = {}

    for website, stats in website_stats.items():
        serializable_website_stats[website] = {
            "packets": stats["packets"],
            "bytes": stats["bytes"],
            "protocols": dict(stats["protocols"]),
            "server_ips": dict(stats["server_ips"])
        }

    return {
        "total_packets": len(results),
        "total_bytes": sum(int(packet.get("size") or 0) for packet in results),
        "packets": results,
        "protocol_counts": dict(protocol_counter),
        "website_counts": dict(website_counter),
        "ip_counts": dict(ip_counter),
        "website_stats": serializable_website_stats
    }


    

    # for item in results:
    #     print(
    #         f'\n{item["timestamp"]}'
    #         f'\n{item["source_ip"]} -> {item["destination_ip"]}'
    #         f'\nNetwork: {item["network_protocol"]}'
    #         f'\nTransport: {item["transport_protocol"]}'
    #         f'\nApplication: {item["application_protocol"]}'
    #         f'\nPorts: {item["source_port"]} -> '
    #         f'{item["destination_port"]}'
    #         f'\nTCP flags: {item["tcp_flags"]}'
    #         f'\nSize: {item["size"]} bytes'
    #         f'\nDNS query: {item["dns_query"]}'
    #         f'\nWebsite: {item["website"]}'
    #     )

    # print("\n" + "=" * 90)
    # print("WEBSITE VISIT SUMMARY")
    # print("=" * 90)

    # if website_counter:

    #     for website, count in website_counter.most_common():

    #         print(f"{website:<45} {count} packets")

    # else:

    #     print("No websites identified.")


    # print("\n" + "=" * 90)
    # print("APPLICATION PROTOCOL SUMMARY")
    # print("=" * 90)

    # for protocol, count in protocol_counter.most_common():

    #     print(f"{protocol:<30} {count} packets")


    # print("\n" + "=" * 90)
    # print("DESTINATION IP SUMMARY")
    # print("=" * 90)

    # for ip, count in ip_counter.most_common(15):

    #     print(f"{ip:<30} {count} packets")

    # print("\n" + "=" * 90)
    # print("TRAFFIC BREAKDOWN")
    # print("=" * 90)

    # if web_stats:
    #     for website, stats in web_stats.items():
    #         print(f"{website:<45} {stats['packets']} packets, "f"{stats['bytes']} bytes")
    #     else: 
    #         print("No websites identified.")


    # print("\n" + "=" * 90)
    # print("CAPTURE SUMMARY")
    # print("=" * 90)

    # print(f"Total packets analysed: {len(results)}")
    # print(f"Unique websites identified: {len(website_counter)}")
    # print(f"Unique destination IPs: {len(ip_counter)}")



if __name__ == "__main__":

    analyse_capture(str(capture_file))