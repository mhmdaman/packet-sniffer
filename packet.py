from flask import Flask, jsonify
from flask_cors import CORS
from scapy.all import sniff, IP, TCP, UDP, DNS, DNSQR
import threading
import datetime

app = Flask(__name__)
CORS(app)

packets_list = []
sniffer_thread = None
sniffing = False


# Function to process packets
def process_packet(packet):
    packet_info = {
        "time": str(datetime.datetime.now()),
        "src_ip": packet[IP].src if packet.haslayer(IP) else None,
        "dst_ip": packet[IP].dst if packet.haslayer(IP) else None,
        "protocol": None,
        "dns_query": None
    }

    if packet.haslayer(TCP):
        packet_info["protocol"] = "TCP"
    elif packet.haslayer(UDP):
        packet_info["protocol"] = "UDP"

    if packet.haslayer(DNS) and packet.haslayer(DNSQR):
        packet_info["protocol"] = "DNS"
        packet_info["dns_query"] = packet[DNSQR].qname.decode(errors="ignore")

    packets_list.append(packet_info)
    if len(packets_list) > 100:
        packets_list.pop(0)


def start_sniffer():
    sniff(prn=process_packet, store=False, stop_filter=lambda x: not sniffing)


@app.route("/api/start", methods=["POST"])
def start_capture():
    global sniffer_thread, sniffing
    if not sniffing:
        sniffing = True
        sniffer_thread = threading.Thread(target=start_sniffer, daemon=True)
        sniffer_thread.start()
    return jsonify({"status": "sniffing started"})


@app.route("/api/stop", methods=["POST"])
def stop_capture():
    global sniffing
    sniffing = False
    return jsonify({"status": "sniffing stopped"})


@app.route("/api/packets", methods=["GET"])
def get_packets():
    return jsonify(packets_list[-20:])


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8000, debug=True)
