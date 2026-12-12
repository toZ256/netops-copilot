from collections import Counter
from pathlib import Path
from pydantic import BaseModel
from scapy.all import rdpcap, IP, TCP, ARP
from scapy.contrib.ospf import OSPF_Hdr, OSPF_Hello


class PcapReport(BaseModel):
    file_name: str
    total_packets: int
    tcp_rst_count: int
    tcp_syn_count: int
    arp_broadcast_count: int
    top_arp_sources: dict[str, int]
    ospf_anomalies: list[str]
    detected_flags: list[str]


def analyze_pcap_anomalies(file_path: str) -> dict:
    """
    Menganalisis file tangkapan jaringan (.pcap/.pcapng) untuk mendeteksi anomali
    level paket seperti OSPF parameter mismatch, ARP storm, dan lonjakan TCP Reset.
    """
    path = Path(file_path)
    if not path.exists():
        return {"error": f"File tidak ditemukan: {file_path}"}

    packets = rdpcap(str(path))
    tcp_rst = 0
    tcp_syn = 0
    arp_bcast = 0
    arp_sources = Counter()

    # Menyimpan parameter OSPF Hello per source IP: {src_ip: (area_id, hello_int, dead_int, mask)}
    ospf_neighbors: dict[str, tuple] = {}
    ospf_anomalies: list[str] = []
    flags: list[str] = []

    for pkt in packets:
        # 1. Analisis TCP Flags
        if pkt.haslayer(TCP):
            tcp_flags = pkt[TCP].flags
            if tcp_flags & 0x04:  # RST
                tcp_rst += 1
            if tcp_flags == 0x02:  # Pure SYN
                tcp_syn += 1

        # 2. Analisis ARP Broadcast
        if pkt.haslayer(ARP) and pkt[ARP].op == 1:  # who-has
            arp_bcast += 1
            arp_sources[pkt[ARP].psrc] += 1

        # 3. Analisis OSPF Hello Parameters (Protocol 89)
        if pkt.haslayer(IP) and pkt.haslayer(OSPF_Hdr) and pkt.haslayer(OSPF_Hello):
            src_ip = pkt[IP].src
            area_id = pkt[OSPF_Hdr].area
            hello_int = pkt[OSPF_Hello].hellointerval
            dead_int = pkt[OSPF_Hello].deadinterval
            netmask = pkt[OSPF_Hello].mask
            ospf_neighbors[src_ip] = (area_id, hello_int, dead_int, netmask)

    # Evaluasi konsistensi parameter antar router OSPF
    ips = list(ospf_neighbors.keys())
    if len(ips) >= 2:
        base_ip = ips[0]
        base_area, base_hello, base_dead, base_mask = ospf_neighbors[base_ip]
        for peer_ip in ips[1:]:
            p_area, p_hello, p_dead, p_mask = ospf_neighbors[peer_ip]
            if base_area != p_area:
                ospf_anomalies.append(
                    f"OSPF Area ID Mismatch antara {base_ip} (Area {base_area}) dan {peer_ip} (Area {p_area})"
                )
            if base_hello != p_hello or base_dead != p_dead:
                ospf_anomalies.append(
                    f"OSPF Timer Mismatch antara {base_ip} ({base_hello}/{base_dead}s) dan {peer_ip} ({p_hello}/{p_dead}s)"
                )
            if base_mask != p_mask:
                ospf_anomalies.append(
                    f"OSPF Subnet Mask Mismatch antara {base_ip} ({base_mask}) dan {peer_ip} ({p_mask})"
                )

    # Heuristik ringkasan anomali
    if ospf_anomalies:
        flags.append("OSPF_ADJACENCY_FAILURE")
    if arp_bcast > 100:
        flags.append("HIGH_ARP_BROADCAST_RATE")
    if tcp_rst > 20:
        flags.append("ELEVATED_TCP_RESETS")
    if tcp_syn > 50 and tcp_rst > (tcp_syn * 0.5):
        flags.append("POSSIBLE_PORT_SCAN_OR_REJECTED_SERVICE")

    report = PcapReport(
        file_name=path.name,
        total_packets=len(packets),
        tcp_rst_count=tcp_rst,
        tcp_syn_count=tcp_syn,
        arp_broadcast_count=arp_bcast,
        top_arp_sources=dict(arp_sources.most_common(3)),
        ospf_anomalies=ospf_anomalies,
        detected_flags=flags if flags else ["NO_CRITICAL_PACKET_ANOMALY"],
    )
    return report.model_dump()