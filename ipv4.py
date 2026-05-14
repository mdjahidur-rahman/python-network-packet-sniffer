# This is to convert packets which is in bits to bytes and then to readable format
# IPv4 Header is 20 Bytes
# Field	                    Size
# Version + IHL	            1 byte (split)
# Type of Service	        1 byte
# Total Length	            2 bytes
# Identification	        2 bytes
# Flags + Fragment Offset	2 bytes
# TTL	                    1 byte
# Protocol	                1 byte
# Header Checksum	        2 bytes
# Source IP	                4 bytes
# Destination IP	        4 bytes

import struct
import socket

class IPv4:
    def __init__(self, raw_data):
        self.raw_data = raw_data
        self.unpack_ipv4_header()

    def unpack_ipv4_header(self):
        unpacked_data = struct.unpack('!BBHHHBBH4s4s', self.raw_data[:20])
        # ! → network byte order (big endian)
        # B → 1 byte
        # H → 2 bytes
        # 4s → 4-byte string (IP address)
        self.version_ihl = unpacked_data[0]
        self.tos = unpacked_data[1]
        self.total_length = unpacked_data[2]
        self.identification = unpacked_data[3]
        self.flags_fragment = unpacked_data[4]
        self.ttl = unpacked_data[5]
        self.protocol = unpacked_data[6]
        self.header_checksum = unpacked_data[7]
        self.src = unpacked_data[8]
        self.target = unpacked_data[9]

        # Split first 4 bit version and last 4 bit IHL
        self.version = self.version_ihl >> 4
        self.ihl = self.version_ihl & 15

        # Convert IPs to readable format
        self.src_ip = socket.inet_ntoa(self.src)
        self.target_ip = socket.inet_ntoa(self.target)
        