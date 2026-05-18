import datetime
import string
import socket
import threading
from scapy.all import IP, IPv6, TCP, UDP, ICMP, DNS, ARP, Raw

# ──────────────────────────────────────────────────────────────
# Hostname Resolution with Thread-Safe Cache
# ──────────────────────────────────────────────────────────────

# Hardcoded well-known public IP → friendly name mapping
_WELL_KNOWN_IPS = {
    # Google
    "8.8.8.8":          "Google DNS",
    "8.8.4.4":          "Google DNS 2",
    "142.250.0.0":      "Google",
    "216.58.0.0":       "Google",
    "172.217.0.0":      "Google",
    "74.125.0.0":       "Google",
    # Cloudflare
    "1.1.1.1":          "Cloudflare DNS",
    "1.0.0.1":          "Cloudflare DNS 2",
    "104.16.0.0":       "Cloudflare",
    "104.17.0.0":       "Cloudflare",
    # Microsoft / Azure
    "13.107.0.0":       "Microsoft",
    "20.0.0.0":         "Microsoft Azure",
    "40.0.0.0":         "Microsoft Azure",
    "52.0.0.0":         "Microsoft Azure",
    "13.64.0.0":        "Microsoft Azure",
    # Akamai
    "23.0.0.0":         "Akamai CDN",
    "104.64.0.0":       "Akamai CDN",
    # Amazon AWS
    "52.92.0.0":        "Amazon AWS",
    "54.0.0.0":         "Amazon AWS",
    "99.83.0.0":        "Amazon AWS",
    # Meta / Facebook
    "31.13.0.0":        "Meta (Facebook)",
    "157.240.0.0":      "Meta (Facebook)",
    # Quad9 DNS
    "9.9.9.9":          "Quad9 DNS",
    "149.112.112.112":  "Quad9 DNS 2",
    # OpenDNS
    "208.67.222.222":   "OpenDNS",
    "208.67.220.220":   "OpenDNS 2",
    # Common localhost
    "127.0.0.1":        "Localhost",
    "0.0.0.0":          "Any",
    "255.255.255.255":  "Broadcast",
}

# Thread-safe DNS resolution cache
_dns_cache = {}
_dns_cache_lock = threading.Lock()

# Private IP prefixes that should not be reverse-DNS looked up externally
_PRIVATE_PREFIXES = (
    "10.", "192.168.", "172.16.", "172.17.", "172.18.", "172.19.",
    "172.20.", "172.21.", "172.22.", "172.23.", "172.24.", "172.25.",
    "172.26.", "172.27.", "172.28.", "172.29.", "172.30.", "172.31.",
    "169.254.", "127.", "::1", "fe80:"
)

def _is_private_ip(ip):
    """Returns True if the IP is a private/link-local address."""
    for prefix in _PRIVATE_PREFIXES:
        if ip.startswith(prefix):
            return True
    return False

def _is_well_known(ip):
    """
    Checks the well-known map for an exact match first,
    then checks subnet-level /16 prefix matches (first two octets).
    """
    # Exact match
    if ip in _WELL_KNOWN_IPS:
        return _WELL_KNOWN_IPS[ip]
    # /16 prefix match (e.g. 142.250.x.x → Google)
    parts = ip.split('.')
    if len(parts) >= 2:
        prefix16 = f"{parts[0]}.{parts[1]}.0.0"
        if prefix16 in _WELL_KNOWN_IPS:
            return _WELL_KNOWN_IPS[prefix16]
    return None

def resolve_hostname(ip):
    """
    Resolves an IP address to a human-readable hostname or friendly service name.
    Uses a thread-safe in-memory cache so each IP is only ever looked up once.
    Falls back to the raw IP string on failure.
    """
    if not ip or ip in ("N/A", "0.0.0.0", ""):
        return ip

    # 1. Fast path: well-known hardcoded IPs
    known = _is_well_known(ip)
    if known:
        return known

    # 2. Cache lookup (thread-safe read)
    with _dns_cache_lock:
        if ip in _dns_cache:
            return _dns_cache[ip]

    # 3. Skip external reverse DNS for private IPs (would be slow/useless)
    if _is_private_ip(ip):
        with _dns_cache_lock:
            _dns_cache[ip] = ip  # Cache as-is
        return ip

    # 4. Attempt live reverse DNS lookup with a short timeout
    hostname = ip
    try:
        old_timeout = socket.getdefaulttimeout()
        socket.setdefaulttimeout(0.5)  # 500ms maximum per DNS query
        result = socket.gethostbyaddr(ip)
        raw_host = result[0]  # e.g. "dns.google"
        # Truncate overly long reverse DNS names for readability
        if len(raw_host) > 40:
            parts = raw_host.split('.')
            # Keep last 3 domain parts: e.g. "server.google.com"
            hostname = ".".join(parts[-3:]) if len(parts) >= 3 else raw_host
        else:
            hostname = raw_host
        socket.setdefaulttimeout(old_timeout)
    except Exception:
        pass  # Lookup failed → keep raw IP

    # 5. Cache result
    with _dns_cache_lock:
        _dns_cache[ip] = hostname

    return hostname

def get_printable_payload(payload_bytes):
    """
    Decodes payload bytes into a readable string showing printable characters,
    replacing unprintable characters with a dot (.) like in traditional packet dumps.
    """
    if not payload_bytes:
        return ""
    
    # Try decoding UTF-8 first, but fallback to character filtering
    try:
        decoded = payload_bytes.decode('utf-8', errors='ignore')
        # Filter for printable ASCII or standard whitespace
        printable = []
        for char in decoded:
            if char in string.printable:
                printable.append(char)
            else:
                printable.append('.')
        return "".join(printable).strip()
    except Exception:
        pass
        
    # Hex-like printable extraction
    printable = []
    for byte in payload_bytes:
        if 32 <= byte <= 126 or byte in (9, 10, 13): # printable range + tab/newline
            printable.append(chr(byte))
        else:
            printable.append('.')
    return "".join(printable).strip()

def get_hex_payload(payload_bytes):
    """
    Returns the payload formatted as a standard spaced hex dump.
    """
    if not payload_bytes:
        return ""
    # Convert bytes to hex block
    hex_str = payload_bytes.hex()
    # Chunk by 2 characters (bytes) and space them
    chunks = [hex_str[i:i+2] for i in range(0, len(hex_str), 2)]
    
    # Group in chunks of 8 or 16 for better readability
    formatted_chunks = []
    for idx, chunk in enumerate(chunks):
        formatted_chunks.append(chunk)
        if (idx + 1) % 16 == 0:
            formatted_chunks.append("\n")
        elif (idx + 1) % 8 == 0:
            formatted_chunks.append("  ")
        else:
            formatted_chunks.append(" ")
            
    return "".join(formatted_chunks).strip().upper()

def get_tcp_flags(tcp_layer):
    """
    Decodes TCP flags into human-readable flags list.
    """
    flags_map = {
        'F': 'FIN',
        'S': 'SYN',
        'R': 'RST',
        'P': 'PSH',
        'A': 'ACK',
        'U': 'URG',
        'E': 'ECE',
        'C': 'CWR'
    }
    flags = []
    for flag_char in str(tcp_layer.flags):
        if flag_char in flags_map:
            flags.append(flags_map[flag_char])
    return ", ".join(flags) if flags else str(tcp_layer.flags)

def parse_packet(packet, packet_id):
    """
    Parses a Scapy packet into a JSON-serializable dictionary.
    Handles exceptions defensively to prevent sniffer crashes.
    """
    # Initialize default fields
    parsed = {
        "id": packet_id,
        "time": datetime.datetime.now().strftime("%H:%M:%S.%f")[:-3],
        "src_ip": "N/A",
        "dst_ip": "N/A",
        "src_host": "N/A",   # Human-readable hostname or service name
        "dst_host": "N/A",   # Human-readable hostname or service name
        "src_port": None,
        "dst_port": None,
        "protocol": "OTHER",
        "length": len(packet),
        "ttl": None,
        "flags": None,
        "layers": [],
        "payload_text": "",
        "payload_hex": ""
    }

    try:
        # Extract layers list
        temp_packet = packet
        while temp_packet:
            parsed["layers"].append(temp_packet.name)
            temp_packet = temp_packet.payload
            
        # Detect Level 3 (Network Layer) info
        if IP in packet:
            parsed["src_ip"] = packet[IP].src
            parsed["dst_ip"] = packet[IP].dst
            parsed["ttl"] = packet[IP].ttl
            parsed["protocol"] = "IP"
        elif IPv6 in packet:
            parsed["src_ip"] = packet[IPv6].src
            parsed["dst_ip"] = packet[IPv6].dst
            parsed["ttl"] = packet[IPv6].hlim
            parsed["protocol"] = "IPv6"
        elif ARP in packet:
            parsed["src_ip"] = packet[ARP].psrc
            parsed["dst_ip"] = packet[ARP].pdst
            parsed["protocol"] = "ARP"
            
        # Detect Level 4 (Transport Layer) & Application layer info
        if TCP in packet:
            parsed["src_port"] = packet[TCP].sport
            parsed["dst_port"] = packet[TCP].dport
            parsed["flags"] = get_tcp_flags(packet[TCP])
            
            # Sub-protocol categorization based on common ports
            if packet[TCP].sport == 443 or packet[TCP].dport == 443:
                parsed["protocol"] = "HTTPS"
            elif packet[TCP].sport == 80 or packet[TCP].dport == 80:
                parsed["protocol"] = "HTTP"
            elif packet[TCP].sport == 22 or packet[TCP].dport == 22:
                parsed["protocol"] = "SSH"
            elif packet[TCP].sport == 21 or packet[TCP].dport == 21:
                parsed["protocol"] = "FTP"
            else:
                parsed["protocol"] = "TCP"
                
        elif UDP in packet:
            parsed["src_port"] = packet[UDP].sport
            parsed["dst_port"] = packet[UDP].dport
            
            if DNS in packet or packet[UDP].sport == 53 or packet[UDP].dport == 53:
                parsed["protocol"] = "DNS"
            elif packet[UDP].sport == 67 or packet[UDP].dport == 67 or packet[UDP].sport == 68 or packet[UDP].dport == 68:
                parsed["protocol"] = "DHCP"
            else:
                parsed["protocol"] = "UDP"
                
        elif ICMP in packet:
            parsed["protocol"] = "ICMP"
            # Add simple ICMP type detail if available
            try:
                icmp_type = packet[ICMP].type
                icmp_code = packet[ICMP].code
                parsed["flags"] = f"Type: {icmp_type}, Code: {icmp_code}"
            except Exception:
                pass

        # Extract Raw Payload details
        if Raw in packet:
            raw_payload = packet[Raw].load
            parsed["payload_text"] = get_printable_payload(raw_payload)
            parsed["payload_hex"] = get_hex_payload(raw_payload)

        # Resolve human-readable hostnames for src and dst IPs
        parsed["src_host"] = resolve_hostname(parsed["src_ip"])
        parsed["dst_host"] = resolve_hostname(parsed["dst_ip"])

    except Exception as e:
        # Prevent any parsing exceptions from bringing down the thread
        parsed["protocol"] = "ERROR"
        parsed["payload_text"] = f"Parsing Error: {str(e)}"
        
    return parsed
