def parse_packet(packet):
    data = packet["data"]
    linktype = packet["linktype"]

    # Find where the IP header starts
    
    if linktype == 0:  # Loopback
        if len(data) < 4:
            return None

        family = int.from_bytes(
            data[0:4], packet["byte_order"]
        )

        if family != 2:  #  (IPv4)
            return None

        ip_data = data[4:]

    elif linktype == 1:  # Ethernet
        if len(data) < 14:
            return None

        # EtherType identifies   protocol
        ethertype = int.from_bytes(data[12:14], "big")

        if ethertype != 0x0800:  # IPv4
            return None

        ip_data = data[14:]

    elif linktype == 101:  # Raw IP
        ip_data = data

    else:  # Unsupported link type
        return None

    # Minimum IPv4 header size is 20 bytes
    if len(ip_data) < 20:
        return None

    # First 4 bits contain the IP version
    version = ip_data[0] >> 4

    # Last 4 bits contain IHL in 32-bit words
    header_length = (ip_data[0] & 0x0F) * 4

    # Total IPv4 packet length, including the IP header
    total_length = int.from_bytes(ip_data[2:4], "big")

    if version != 4 or header_length < 20: # Minimum IPv4 header size is 20 bytes
        return None

    if total_length < header_length or len(ip_data) < total_length:
        return None

    # Check the More Fragments flag and fragment offset
    fragment_info = int.from_bytes(ip_data[6:8], "big")

    if fragment_info & 0x3FFF:
        return None  # Ignore fragmented packets for now

    # Protocol field indicates the transport layer protocol
    protocol = ip_data[9]

    source_ip = ".".join(str(b) for b in ip_data[12:16])
    destination_ip = ".".join(str(b) for b in ip_data[16:20])

    source_port = None
    destination_port = None

    # Skip the IP header and exclude Ethernet padding
    transport_data = ip_data[header_length:total_length]

    if protocol == 6:  # TCP
        if len(transport_data) < 20:
            return None

        # TCP data offset contains the header length
        tcp_header_length = (transport_data[12] >> 4) * 4

        if tcp_header_length < 20 or tcp_header_length > len(transport_data):
            return None

    elif protocol == 17:  # UDP
        if len(transport_data) < 8:
            return None

        # UDP length includes the header and payload
        udp_length = int.from_bytes(transport_data[4:6], "big")

        if udp_length < 8 or udp_length > len(transport_data): # UDP length includes the header and payload
            return None

    # TCP and UDP store their ports in the first 4 bytes
    if protocol in (6, 17):
        source_port = int.from_bytes(transport_data[0:2], "big")
        destination_port = int.from_bytes(transport_data[2:4], "big")

    return {
        "timestamp": packet["timestamp"],
        "ip_version": version,
        "protocol": protocol,
        "source_ip": source_ip,
        "destination_ip": destination_ip,
        "source_port": source_port,
        "destination_port": destination_port,
        "header_length": header_length,
        "total_length": total_length
    }