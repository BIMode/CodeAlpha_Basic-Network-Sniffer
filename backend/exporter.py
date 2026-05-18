import csv
from scapy.all import wrpcap
from backend.packet_parser import parse_packet

def export_to_pcap(packet_list, filepath):
    """
    Exports a list of raw Scapy packets to a standard PCAP file.
    """
    try:
        if not packet_list:
            return False, "No packets to export."
        wrpcap(filepath, packet_list)
        return True, f"Successfully exported {len(packet_list)} packets to PCAP."
    except Exception as e:
        return False, f"Failed to export PCAP: {str(e)}"

def export_to_csv(packet_list, filepath):
    """
    Parses a list of raw Scapy packets and exports details to a CSV spreadsheet.
    """
    try:
        if not packet_list:
            return False, "No packets to export."
            
        fields = [
            "ID", "Timestamp", "Source IP", "Destination IP", 
            "Source Port", "Destination Port", "Protocol", 
            "Length (Bytes)", "TTL", "Flags", "Layers", "Payload Preview"
        ]
        
        with open(filepath, mode='w', newline='', encoding='utf-8') as csv_file:
            writer = csv.writer(csv_file)
            writer.writerow(fields)
            
            for idx, pkt in enumerate(packet_list):
                parsed = parse_packet(pkt, idx + 1)
                writer.writerow([
                    parsed["id"],
                    parsed["time"],
                    parsed["src_ip"],
                    parsed["dst_ip"],
                    parsed["src_port"] if parsed["src_port"] is not None else "",
                    parsed["dst_port"] if parsed["dst_port"] is not None else "",
                    parsed["protocol"],
                    parsed["length"],
                    parsed["ttl"] if parsed["ttl"] is not None else "",
                    parsed["flags"] if parsed["flags"] is not None else "",
                    " -> ".join(parsed["layers"]),
                    parsed["payload_text"]
                ])
                
        return True, f"Successfully exported {len(packet_list)} packets to CSV."
    except Exception as e:
        return False, f"Failed to export CSV: {str(e)}"
