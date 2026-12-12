import re
from pathlib import Path

# Pola standar Cisco IOS Syslog: %FACILITY-SEVERITY-MNEMONIC: Message
CISCO_SYSLOG_PATTERN = re.compile(
    r"(?P<timestamp>[A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2}(?:\.\d+)?)\s*:?\s*"
    r"%(?P<facility>[A-Z0-9_]+)-(?P<severity>[0-7])-(?P<mnemonic>[A-Z0-9_]+):\s*(?P<message>.*)"
)


def parse_cisco_syslog(log_input: str) -> dict:
    """
    Mem-parsing teks mentah atau path file syslog Cisco IOS untuk mengekstrak
    kode error (facility-severity-mnemonic), interface terdampak, dan ringkasan insiden.
    """
    path = Path(log_input)
    raw_text = path.read_text(encoding="utf-8") if path.exists() and path.is_file() else log_input

    parsed_events = []
    mnemonics_seen = set()
    interfaces_seen = set()

    for line in raw_text.splitlines():
        match = CISCO_SYSLOG_PATTERN.search(line)
        if match:
            data = match.groupdict()
            code = f"%{data['facility']}-{data['severity']}-{data['mnemonic']}"
            mnemonics_seen.add(code)

            # Ekstrak nama interface Cisco (GigabitEthernet0/1, FastEthernet0/24, Vlan10, dll.)
            intf_matches = re.findall(
                r"\b(?:GigabitEthernet|FastEthernet|TenGigabitEthernet|Serial|Vlan|Port-channel)\d+(?:/\d+)*\b",
                data["message"],
            )
            interfaces_seen.update(intf_matches)

            parsed_events.append(
                {
                    "timestamp": data["timestamp"],
                    "error_code": code,
                    "severity": int(data["severity"]),
                    "message": data["message"].strip(),
                }
            )

    return {
        "total_matched_events": len(parsed_events),
        "unique_error_codes": sorted(mnemonics_seen),
        "affected_interfaces": sorted(interfaces_seen),
        "events": parsed_events[-10:],  # Ambil 10 kejadian terbaru agar hemat token
    }