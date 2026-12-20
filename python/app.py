from time import sleep
from rich.live import Live

# Import local modules
from data_listener import PacketListener
import ui_renderer

def main():
    import argparse
    ap = argparse.ArgumentParser(description="Sniffer terminal dashboard")
    ap.add_argument("--dashboard", help="sniffer endpoint (default: unix:@sniffer-dashboard)")
    args = ap.parse_args()

    # 1. Initialize the listener
    listener = PacketListener(args.dashboard)
    print("[*] Dashboard initialized. Waiting for packets from C sniffer...")

    # 2. Create screen layout
    layout = ui_renderer.create_layout()
    
    # 3. Main loop
    with Live(layout, refresh_per_second=4, screen=True):
        while True:
            try:
                # A. Fetch new data
                listener.fetch_packets()
                
                # B. Update UI components
                table = ui_renderer.render_packet_table(listener.get_history())
                stats = ui_renderer.render_stats_panel(
                    listener.get_top_talkers(),
                    listener.get_protocol_stats(),
                    listener.get_total_traffic()
                )
                security = ui_renderer.render_security_panel(
                    listener.get_security_report()
                )

                # C. Update layout
                layout["packets"].update(table)
                layout["stats"].update(stats)
                layout["security"].update(security)
                
                # D. Short sleep for CPU
                sleep(0.1)
                
            except KeyboardInterrupt:
                break

if __name__ == "__main__":
    main()