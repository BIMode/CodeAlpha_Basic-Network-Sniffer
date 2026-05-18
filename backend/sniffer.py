import threading
import socket
from scapy.all import sniff, conf
from backend.packet_parser import parse_packet

# Thread-safe global state for the packet sniffer
class PacketSniffer:
    def __init__(self):
        self.sniff_thread = None
        self.is_running = False
        self.stop_event = threading.Event()
        self.packet_counter = 0
        self.captured_packets_buffer = []  # Buffer for PCAP/CSV export
        self.max_buffer_size = 5000        # Prevent memory leaks

    def get_interfaces(self):
        """
        Detects active network interfaces on Windows and returns a list of dictionaries
        with their name, description, and IP address.
        """
        interfaces = []
        try:
            # conf.ifaces lists interfaces nicely in Scapy
            for iface_name, iface_info in conf.ifaces.items():
                # Extract clean IP address
                ip = iface_info.ip if iface_info.ip else "No IP"
                
                # Get descriptive name
                desc = iface_info.description or iface_info.name
                
                # Filter out standard loops/tunnel adaptors to make it cleaner, or keep them all
                interfaces.append({
                    "id": iface_info.pcap_name if hasattr(iface_info, 'pcap_name') else iface_name,
                    "name": desc,
                    "ip": ip,
                    "mac": iface_info.mac if hasattr(iface_info, 'mac') else "N/A"
                })
        except Exception as e:
            # Fallback if scapy conf.ifaces fails
            try:
                hostname = socket.gethostname()
                ip_address = socket.gethostbyname(hostname)
                interfaces.append({
                    "id": "default",
                    "name": f"Default Interface ({hostname})",
                    "ip": ip_address,
                    "mac": "N/A"
                })
            except Exception:
                interfaces.append({
                    "id": "default",
                    "name": "Default Interface",
                    "ip": "127.0.0.1",
                    "mac": "N/A"
                })
        
        # Sort interfaces: put interfaces with real IPs first
        interfaces.sort(key=lambda x: (x["ip"] == "No IP" or x["ip"] == "127.0.0.1" or x["ip"] == "0.0.0.0", x["name"]))
        return interfaces

    def _sniff_loop(self, iface, bpf_filter, socketio_callback):
        """
        Internal sniffing execution loop run inside a background thread.
        """
        self.packet_counter = 0
        self.captured_packets_buffer = []
        
        def scapy_callback(pkt):
            # If stopped, don't parse or process
            if self.stop_event.is_set():
                return
            
            self.packet_counter += 1
            
            # Save packet to export buffer (thread-safe append)
            if len(self.captured_packets_buffer) < self.max_buffer_size:
                self.captured_packets_buffer.append(pkt)
            
            # Parse packet to JSON format
            parsed = parse_packet(pkt, self.packet_counter)
            
            # Emit via WebSocket callback
            if socketio_callback:
                socketio_callback(parsed)

        def stop_check(pkt):
            return self.stop_event.is_set()

        sniff_kwargs = {
            "prn": scapy_callback,
            "store": False,
            "stop_filter": stop_check
        }

        # Apply interface if specified and not default
        if iface and iface != "default" and iface != "auto":
            sniff_kwargs["iface"] = iface

        # Apply standard BPF filter if specified
        if bpf_filter and bpf_filter.strip():
            sniff_kwargs["filter"] = bpf_filter.strip()

        try:
            sniff(**sniff_kwargs)
        except Exception as e:
            # Notify frontend of capture error if possible
            if socketio_callback:
                socketio_callback({
                    "id": -1,
                    "time": "",
                    "src_ip": "SYSTEM",
                    "dst_ip": "ERROR",
                    "protocol": "SYSTEM",
                    "length": 0,
                    "payload_text": f"Capture error: {str(e)}. Make sure to run as Administrator and that Npcap is installed."
                })
        finally:
            self.is_running = False

    def start(self, iface, bpf_filter, socketio_callback):
        """
        Starts the sniffing loop in a background thread.
        """
        if self.is_running:
            return False, "Sniffer is already running."

        self.is_running = True
        self.stop_event.clear()
        
        self.sniff_thread = threading.Thread(
            target=self._sniff_loop,
            args=(iface, bpf_filter, socketio_callback),
            daemon=True
        )
        self.sniff_thread.start()
        return True, "Sniffer started successfully."

    def stop(self):
        """
        Stops the sniffing thread gracefully.
        """
        if not self.is_running:
            return False, "Sniffer is not running."

        self.stop_event.set()
        self.is_running = False
        
        if self.sniff_thread:
            self.sniff_thread.join(timeout=2.0)
            self.sniff_thread = None
            
        return True, "Sniffer stopped successfully."
