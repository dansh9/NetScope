# NetScope

**Low-Level Network Analysis & OS-Level Process Inspection**

NetScope is a Python-based network analysis toolkit that bridges raw network traffic and operating system internals. It combines binary protocol parsing, real-time flow tracking, process identification, and concurrent socket monitoring within a modular architecture.

## Core Features

- **Live Network Capture** — continuous packet streaming through Dumpcap and inter-process communication.
- **Low-Level Protocol Parsing** — direct binary analysis of PCAP, IPv4, TCP, and UDP headers.
- **Multi-Interface Support** — Loopback, Ethernet, and Raw IP capture formats.
- **Network Flow Analysis** — bidirectional 5-tuple tracking and real-time traffic statistics.
- **Process-to-Flow Correlation** — TCP flow matching against OS socket metadata, including process IDs, names, and connection states, using a post-capture snapshot.
- **Concurrent Connection Monitoring** — independent worker thread collecting timestamped socket snapshots.
- **Thread Synchronization** — event-driven termination, shared memory management, and graceful resource cleanup.
- **Connection Event Logging** — structured JSONL records of TCP connection lifecycle events.

## System Architecture

```text
Dumpcap Process          Operating System
       │                        │
   stdout Pipe              Socket Table
       │                        │
 ┌─────▼────────────────────────▼─────┐
 │           NetScope Process         │
 │                                    │
 │    Main Thread    Snapshot Worker  │
 │         │                 │        │
 │    PCAP Streaming    OS Inspection │
 │    Binary Parsing    PID Metadata  │
 │    Flow Tracking     History       │
 └────────────────────────────────────┘
```

## Technical Stack

| Domain | Technologies & Concepts |
|---|---|
| Networking | TCP/IP, UDP, Ethernet, PCAP, Sockets |
| Operating Systems | Process Inspection, IPC, PIDs, Socket Tables |
| Concurrency | Multithreading, Shared Memory, Event Synchronization |
| Programming | Python, Binary Parsing, Bitwise Operations, Generators |
| Architecture | Streaming Pipelines, Modular Design, Resource Management |

## Getting Started

Requires Python, Wireshark, and Npcap for live capture on Windows.

```bash
pip install -r requirements.txt
python src/pcap_reader.py
```

Configure the capture interface and Dumpcap path in `src/pcap_reader.py`.

Standalone connection monitoring:

```bash
python src/connection_inspector.py
```

Controlled TCP and UDP experiments are available in `experiments/`.
