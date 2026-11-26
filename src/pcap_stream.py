def iter_pcap(stream):
    global_header = stream.read(24)# רead the global header of the PCAP file

    if len(global_header) != 24:
        raise ValueError("Invalid PCAP header")

    magic = global_header[0:4]

    # Detect byte order and timestamp resolution
    if magic == bytes.fromhex("d4c3b2a1"):
        byte_order = "little"
        time_divisor = 1_000_000

    elif magic == bytes.fromhex("a1b2c3d4"):
        byte_order = "big"
        time_divisor = 1_000_000

    elif magic == bytes.fromhex("4d3cb2a1"):
        byte_order = "little"
        time_divisor = 1_000_000_000

    elif magic == bytes.fromhex("a1b23c4d"):
        byte_order = "big"
        time_divisor = 1_000_000_000

    else:
        raise ValueError("Unsupported PCAP format")

    snaplen = int.from_bytes(
        global_header[16:20], byte_order
    ) # snaplen is the maximum number of bytes captured from each packet

    # Link type is stored in the lower 16 bits
    linktype = int.from_bytes(
        global_header[20:24], byte_order
    ) & 0xFFFF

    while True:
        packet_header = stream.read(16)

        if packet_header == b"":
            break

        if len(packet_header) != 16:
            raise ValueError("Incomplete packet header")

        ts_sec = int.from_bytes(
            packet_header[0:4], byte_order
        )

        ts_fraction = int.from_bytes(
            packet_header[4:8], byte_order
        )

        incl_len = int.from_bytes(
            packet_header[8:12], byte_order
        )

        orig_len = int.from_bytes(
            packet_header[12:16], byte_order
        )

        if incl_len > snaplen or incl_len > orig_len:
            raise ValueError("Invalid packet length")

        packet_data = stream.read(incl_len)

        if len(packet_data) != incl_len:
            raise ValueError("Incomplete packet data")

        timestamp = ts_sec + ts_fraction / time_divisor

        # Return packets one at a time instead of storing all of them
        yield {
            "data": packet_data,
            "timestamp": timestamp,
            "linktype": linktype,
            "byte_order": byte_order,
            "captured_length": incl_len,
            "original_length": orig_len
        }