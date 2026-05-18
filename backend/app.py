import os
import tempfile
from flask import Flask, jsonify, request, send_file
from flask_socketio import SocketIO
from flask_cors import CORS
from backend.sniffer import PacketSniffer
from backend.exporter import export_to_pcap, export_to_csv

# Setup Flask to serve static files from the frontend directory
# Since app.py is in backend/, frontend/ is one folder up
frontend_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "frontend"))
app = Flask(__name__, static_folder=frontend_dir, static_url_path="")
CORS(app)

# Initialize SocketIO with threading async mode for stability with Scapy threads on Windows
socketio = SocketIO(app, cors_allowed_origins="*", async_mode='threading')

# Initialize single global sniffer instance
sniffer = PacketSniffer()

@app.route("/")
def index():
    """Serves the main HTML page."""
    return app.send_static_file("index.html")

@app.route("/api/interfaces", methods=["GET"])
def get_interfaces():
    """Lists all available network interfaces on the machine."""
    interfaces = sniffer.get_interfaces()
    return jsonify({
        "success": True,
        "interfaces": interfaces
    })

@app.route("/api/status", methods=["GET"])
def get_status():
    """Gets the current status of the sniffer."""
    return jsonify({
        "success": True,
        "is_running": sniffer.is_running,
        "packet_count": sniffer.packet_counter
    })

@app.route("/api/start", methods=["POST"])
def start_capture():
    """Starts packet capture on a specified interface."""
    data = request.json or {}
    iface = data.get("interface", "auto")
    bpf_filter = data.get("filter", "")
    
    # Callback to emit live packet data via WebSockets
    def packet_callback(parsed_pkt):
        socketio.emit("packet", parsed_pkt)

    success, message = sniffer.start(iface, bpf_filter, packet_callback)
    return jsonify({
        "success": success,
        "message": message
    })

@app.route("/api/stop", methods=["POST"])
def stop_capture():
    """Stops the active packet capture."""
    success, message = sniffer.stop()
    return jsonify({
        "success": success,
        "message": message
    })

@app.route("/api/export/pcap", methods=["GET"])
def export_pcap():
    """Exports and downloads captured packets as a PCAP file."""
    if not sniffer.captured_packets_buffer:
        return jsonify({"success": False, "message": "No packets captured to export."}), 400
        
    try:
        # Create a temp file path
        temp_dir = tempfile.gettempdir()
        filepath = os.path.join(temp_dir, "netsniff_capture.pcap")
        
        success, message = export_to_pcap(sniffer.captured_packets_buffer, filepath)
        if success:
            return send_file(
                filepath,
                mimetype="application/vnd.tcpdump.pcap",
                as_attachment=True,
                download_name="netsniff_capture.pcap"
            )
        else:
            return jsonify({"success": False, "message": message}), 500
    except Exception as e:
        return jsonify({"success": False, "message": str(e)}), 500

@app.route("/api/export/csv", methods=["GET"])
def export_csv():
    """Exports and downloads captured packets as a CSV spreadsheet."""
    if not sniffer.captured_packets_buffer:
        return jsonify({"success": False, "message": "No packets captured to export."}), 400
        
    try:
        # Create a temp file path
        temp_dir = tempfile.gettempdir()
        filepath = os.path.join(temp_dir, "netsniff_capture.csv")
        
        success, message = export_to_csv(sniffer.captured_packets_buffer, filepath)
        if success:
            return send_file(
                filepath,
                mimetype="text/csv",
                as_attachment=True,
                download_name="netsniff_capture.csv"
            )
        else:
            return jsonify({"success": False, "message": message}), 500
    except Exception as e:
        return jsonify({"success": False, "message": str(e)}), 500

@app.route("/api/clear", methods=["POST"])
def clear_buffer():
    """Clears the captured packet export buffer."""
    sniffer.captured_packets_buffer = []
    sniffer.packet_counter = 0
    return jsonify({
        "success": True,
        "message": "Packet buffer cleared."
    })

if __name__ == "__main__":
    print("*" * 50)
    print("   NETWORK SNIFFER WEB SERVER IS STARTING")
    print("   -> Open your browser at: http://127.0.0.1:5000")
    print("   -> IMPORTANT: Run as Administrator to sniff packet data!")
    print("*" * 50)
    
    # Run the server on port 5000, debug=False to prevent threads restarting twice
    socketio.run(app, host="127.0.0.1", port=5000, debug=False, allow_unsafe_werkzeug=True)
