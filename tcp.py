# TCP Decoder

import struct

# Field	                Size
# Source Port	        2 bytes
# Destination Port	    2 bytes
# Sequence Number	    4 bytes
# Acknowledgment	    4 bytes
# Data Offset + Flags	2 bytes
# Window Size	        2 bytes
# Checksum	            2 bytes
# Urgent Pointer	    2 bytes

class TCP:
    def __init__(self, raw_data):
        self.raw_data = raw_data
        self.unpack_tcp()

    def unpack_tcp(self):
        tcp_header = struct.unpack('!HHLLBBHHH', self.raw_data[:20])
        # ! → network byte order (big endian)
        # B → 1 byte
        # H → 2 bytes
        # 4s → 4-byte string (IP address)



        self.src_port = tcp_header[0]
        self.dest_port = tcp_header[1]
        self.sequence = tcp_header[2]
        self.acknowledgement = tcp_header[3]
        
        # Data Offset + Flags	2 bytes
        # Data Offset (4 bits)
        # Reserved (3 bits)
        # Flags (9 bits)

        offset_reserved = tcp_header[4]
        self.data_offset = (offset_reserved >> 4) * 4

        flags = tcp_header[5]

        self.fin = flags & 1
        self.syn = (flags & 2) >> 1
        self.rst = (flags & 4) >> 2
        self.psh = (flags & 8) >> 3
        self.ack = (flags & 16) >> 4
        self.urg = (flags & 32) >> 5

        self.window = tcp_header[6]
        self.checksum = tcp_header[7]
        self.urgent_pointer = tcp_header[8]
