import json

import dashboard_endpoint
from collections import Counter, deque
from datetime import datetime

class PacketListener:
    """
    Receives the C sniffer's JSON datagrams and processes them.
    """
    def __init__(self, endpoint=None, history_size=25):
        # Non-blocking socket on the shared endpoint (see dashboard_endpoint.py)
        self.endpoint = dashboard_endpoint.resolve(endpoint)
        self.sock = dashboard_endpoint.open_receiver(self.endpoint)
        
        # Data structures
        self.history = deque(maxlen=history_size) # Keep only last 25
        self.ip_counter = Counter()               # Count addresses (IP or MAC)
        self.protocol_counter = Counter()         # Count protocols
        self.total_bytes = 0

        # Latest security summary pushed by the C tracker (msg_type=="security_report")
        self.security_report = None

        # Latest managed-mode summary (msg_type=="net_summary"). In managed mode
        # the C engine sends only a sample of packets, so Ethernet counters come
        # from this summary rather than from counting received packets.
        self.net_summary = None

    def fetch_packets(self):
        """Reads all packets accumulated in buffer"""
        while True:
            try:
                data, _ = self.sock.recvfrom(65535)
                packet = json.loads(data.decode('utf-8'))

                # Route the periodic security summary separately from packets.
                if packet.get('msg_type') == 'security_report':
                    packet['timestamp'] = datetime.now().strftime("%H:%M:%S")
                    self.security_report = packet
                    continue

                if packet.get('msg_type') == 'net_summary':
                    self.net_summary = packet
                    continue

                # Add local time for display
                packet['timestamp'] = datetime.now().strftime("%H:%M:%S")

                self._update_stats(packet)

            except BlockingIOError:
                break # No more data at the moment
            except json.JSONDecodeError as e:
                print(f"[ERROR] JSON decode failed: {e}")
                print(f"[ERROR] Raw data: {data[:200]}")
                continue
            except Exception as e:
                print(f"[ERROR] Unexpected error: {e}")
                continue

    def _update_stats(self, packet):
        self.history.append(packet)
        if packet.get('type') != '802.11':
            return  # Ethernet sample: live list only; stats come from net_summary
        self.total_bytes += packet.get('size', 0)
        
        # Identify protocol type for statistics
        # If WiFi, use subtype (e.g. BEACON), otherwise type (e.g. TCP)
        p_type = packet.get('subtype') if packet.get('type') == '802.11' else packet.get('type')
        if not p_type: p_type = "Unknown"
        self.protocol_counter[p_type] += 1
        
        # Count source (MAC for WiFi, IP for Ethernet)
        src = packet.get('src_mac') if packet.get('type') == '802.11' else packet.get('src_ip')
        
        if src and src != "N/A":
            self.ip_counter[src] += 1

    # --- Getters ---
    def get_history(self):
        return self.history

    def get_top_talkers(self, n=10):
        if self.net_summary:
            return [(t['ip'], t['bytes']) for t in self.net_summary.get('talkers', [])[:n]]
        return self.ip_counter.most_common(n)

    def get_protocol_stats(self):
        if self.net_summary:
            return [(p[0], p[1]) for p in self.net_summary.get('protocols', [])]
        return self.protocol_counter.most_common()

    def get_total_traffic(self):
        if self.net_summary:
            return self.net_summary.get('total_bytes', 0)
        return self.total_bytes

    def get_security_report(self):
        return self.security_report