# udp parser

# Field	            Size
# Source Port	    2 bytes
# Destination Port	2 bytes
# Length	        2 bytes
# Checksum	        2 bytes

import struct

class UDP:
    def __init__(self, raw_data):
        self.raw_data = raw_data
        self.unpack_udp()
    
    def unpack_udp(self):
        udp_header = struct.unpack('!HHHH', self.raw_data[:8])
        # ! → network byte order (big endian)
        # B → 1 byte
        # H → 2 bytes
        # 4s → 4-byte string (IP address)

        self.src_port = udp_header[0]
        self.dest_port = udp_header[1]
        self.length = udp_header[2]
        self.checksum = udp_header[3]

    