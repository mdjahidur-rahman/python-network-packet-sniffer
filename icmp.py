# ICMP Parser

import struct

class ICMP:
    def __init__(self, raw_data):
        self.raw_data = raw_data
        self.unpack_icmp()

    def unpack_icmp(self):
        icmp_header = struct.unpack('!BBH', self.raw_data[:4])

        self.type = icmp_header[0]
        self.code = icmp_header[1]
        self.checksum = icmp_header[2]