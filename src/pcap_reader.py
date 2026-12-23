import socket
import subprocess
import threading
from datetime import datetime
from pcap_stream import iter_pcap
from packet_parser import parse_packet
from connection_inspector import make_snapshot
from connection_inspector import record_snapshots


PCAP_PATH = "experiments/capture.pcap"
DUMPCAP_PATH = r"C:\Program Files\Wireshark\dumpcap.exe"
MODE = "live" # 
INTERFACE = "7" # loopback interface on Windows

PACKET_LIMIT = 1000
CAPTURE_SECONDS = 30
CAPTURE_FILTER = "" # בy default, capture all packets without any filter


def add_flow(flows, packet, timestamp): # understand the flow of packets based on source and destination IPs, ports, and protocol
    if packet["source_port"] is None:
        return None

    key = (
        packet["source_ip"],
        packet["destination_ip"],
        packet["source_port"],
        packet["destination_port"],
        packet["protocol"]
    )

    reverse_key = (key[1], key[0], key[3], key[2], key[4])

    # Group packets from both directions into one flow
    if reverse_key in flows:
        key = reverse_key

    if key not in flows: # Initialize the flow if it doesn't exist
        flows[key] = {"packets": 0, "bytes": 0}

        # Store the capture timestamp of the first packet in the flow
        flows[key]["first_seen"] = timestamp

    # Update the capture timestamp of the latest packet in the flow
    flows[key]["last_seen"] = timestamp

    flows[key]["packets"] += 1
    flows[key]["bytes"] += packet["total_length"]

    return key # Return the key of the updated flow


def read_stream(stream, collect_flows, live_updates=False): # used to read packets from a PCAP stream and optionally collect flow statistics
    flows = {}
    packet_count = 0

    for packet in iter_pcap(stream): # Iterate over packets in the PCAP stream
        packet_count += 1
        parsed = parse_packet(packet) # Parse the packet to extract relevant information

        if parsed is None:
            continue

        # Remove the timestamp from the packet display
        parsed.pop("timestamp", None)

        print("Packet:", packet_count, parsed, flush=True)

        if collect_flows:
            # Pass the original packet capture timestamp from the PCAP record
            key = add_flow(flows, parsed, packet["timestamp"])

            # Display updated flow statistics during live capture
            if live_updates and key is not None:
                print("Flow:", key)

                # Convert timestamps to readable local date and time
                stats = flows[key].copy()
                stats["first_seen"] = str(datetime.fromtimestamp(stats["first_seen"]))
                stats["last_seen"] = str(datetime.fromtimestamp(stats["last_seen"]))

                print("Statistics:", stats, flush=True)

    print("Total packets:", packet_count)
    return flows


def show_summary(flows):
    snapshot = make_snapshot()
    print("Total flows:", len(flows))

    for key, stats in flows.items():
        print("\nFlow:", key)
        print("Packets:", stats["packets"])
        print("IP bytes:", stats["bytes"])

        src_ip, dst_ip, src_port, dst_port, protocol = key

        if protocol != 6:  # TCP only for process matching
            continue

        forward_key = (
            socket.AF_INET, socket.SOCK_STREAM,
            src_ip, src_port, dst_ip, dst_port
        )

        reverse_key = (
            socket.AF_INET, socket.SOCK_STREAM,
            dst_ip, dst_port, src_ip, src_port
        )

        found = False

        for connection_key in (forward_key, reverse_key): # Check both directions of the TCP connection
            metadata = snapshot.get(connection_key)

            # Current ownership is only a possible match for old traffic
            if metadata and metadata["pid"] not in (None, 0):
                print("Possible current process:", metadata["process_name"])
                print("PID:", metadata["pid"])
                print("Status:", metadata["status"])

                found = True

        if not found:
            print("No process found in current snapshot")


def capture_live():
    command = [ # Command to run Dumpcap for live packet capture
        DUMPCAP_PATH, # Path to the Dumpcap executable
        "-i", INTERFACE, # loopback interface
        "-F", "pcap", # Output format is PCAP
        "-w", "-", # Write output to stdout
        "-c", str(PACKET_LIMIT), # Limit the number of packets to capture
        "-a", f"duration:{CAPTURE_SECONDS}" # Limit the capture duration in seconds
    ]

    if CAPTURE_FILTER:
        command += ["-f", CAPTURE_FILTER] # Add a capture filter if specified

    # Shared data between the main thread and the snapshot thread
    history = []
    errors = []
    stop_event = threading.Event()

    # Create a thread to collect connection snapshots
    snapshot_thread = threading.Thread(
        target=record_snapshots,
        args=(stop_event, history, errors),
        name="SnapshotWorker"
    )

    # Start collecting snapshots in the background
    snapshot_thread.start()

    try:
        # Read PCAP bytes from the Dumpcap process
        with subprocess.Popen(command, stdout=subprocess.PIPE) as process: #  generate a subprocess to run Dumpcap and capture its output
            try:
                flows = read_stream(process.stdout, collect_flows=True, live_updates=True) # Read packets from the Dumpcap output stream and process them

                if process.wait() != 0: # Wait for the Dumpcap process to finish and check its exit code
                    raise RuntimeError("Dumpcap failed")

            finally:
                # Stop Dumpcap if reading is interrupted
                if process.poll() is None: # Check if the Dumpcap process is still running
                    process.terminate()
                    process.wait()

    finally:
        # Signal the snapshot thread to stop
        stop_event.set()

        # Wait for the snapshot thread to finish
        snapshot_thread.join()

    # Display snapshot collection information
    print("Snapshots collected:", len(history))

    if errors:
        print("Snapshot worker error:", errors[0])

    show_summary(flows) # Display the final flow summary after capture ends


def main():
    if MODE == "live":
        capture_live()

    elif MODE == "file":
        with open(PCAP_PATH, "rb") as stream:
            flows = read_stream(stream, collect_flows=True)

        show_summary(flows)

    else:
        raise ValueError("Invalid capture mode")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nCapture stopped")