from pathlib import Path
from scapy.all import Ether, IP, wrpcap
from scapy.contrib.ospf import OSPF_Hdr, OSPF_Hello

from src.ingestion.indexer import ingest_knowledge_base
from src.tools.pcap_tool import analyze_pcap_anomalies
from src.tools.syslog_tool import parse_cisco_syslog
from src.tools.rag_tool import search_network_sop


def create_dummy_data():
    Path("data/knowledge_base").mkdir(parents=True, exist_ok=True)
    Path("data/sample_incidents").mkdir(parents=True, exist_ok=True)

    # 1. Buat contoh SOP Markdown
    sop_text = """## Troubleshooting OSPF Neighbor Stuck in INIT or EXSTART
### Symptom: %OSPF-5-ADJCHG or Area ID Mismatch
Jika dua router Cisco gagal membentuk adjacency OSPF dan Wireshark menunjukkan perbedaan Area ID pada paket Hello:
1. Periksa konfigurasi area pada masing-masing interface menggunakan `show ip ospf interface`.
2. Pastikan kedua router berada di Area yang sama, misalnya `network 10.1.1.0 0.0.0.255 area 0`.
3. Verifikasi kembali status neighbor dengan perintah `show ip ospf neighbor` hingga mencapai status `FULL`.
"""
    Path("data/knowledge_base/ospf_sop.md").write_text(sop_text, encoding="utf-8")

    # 2. Sintesis file PCAP dengan OSPF Area ID Mismatch (Area 0 vs Area 1)
    pkt1 = Ether() / IP(src="10.1.1.1", dst="224.0.0.5") / OSPF_Hdr(area="0.0.0.0") / OSPF_Hello(mask="255.255.255.0")
    pkt2 = Ether() / IP(src="10.1.1.2", dst="224.0.0.5") / OSPF_Hdr(area="0.0.0.1") / OSPF_Hello(mask="255.255.255.0")
    wrpcap("data/sample_incidents/ospf_mismatch.pcap", [pkt1, pkt2])


if __name__ == "__main__":
    create_dummy_data()
    ingest_knowledge_base()

    print("\n--- 1. Hasil Analisis PCAP ---")
    print(analyze_pcap_anomalies("data/sample_incidents/ospf_mismatch.pcap"))

    print("\n--- 2. Hasil Parsing Syslog ---")
    sample_log = "Nov 28 19:30:01.123: %OSPF-5-ADJCHG: Process 1, Nbr 10.1.1.2 on GigabitEthernet0/1 from EXSTART to DOWN, Neighbor Down: Dead timer expired"
    print(parse_cisco_syslog(sample_log))

    print("\n--- 3. Hasil Hybrid RAG + Reranker ---")
    print(search_network_sop("OSPF Area ID mismatch between neighbors", top_k=2))