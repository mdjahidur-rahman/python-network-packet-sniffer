import struct

class DNS:
    def __init__(self, raw_data):
        self.raw_data = raw_data
        self.unpack_dns()

    def unpack_dns(self):

        # ==========================
        # DNS Header (12 bytes)
        # ==========================

        dns_header = struct.unpack('!HHHHHH', self.raw_data[:12])

        self.transaction_id = dns_header[0]

        self.flags = dns_header[1]

        self.questions = dns_header[2]

        self.answer_rrs = dns_header[3]

        self.authority_rrs = dns_header[4]

        self.additional_rrs = dns_header[5]


         # ==========================
        # Parse Domain Name
        # ==========================

        self.domain_name = ''

        # Start reading the domain name right after the DNS header ends.
        position = 12

        length = self.raw_data[position]


        while length != 0:

            position += 1

            self.domain_name += (
                self.raw_data[
                    position:position + length
                ].decode()
            ) + '.'

            position += length

            length = self.raw_data[position]


        self.domain_name = (
            self.domain_name[:-1]
        )


        # ==========================
        # Query Type
        # ==========================

        query_type_position = position + 1

        self.query_type = struct.unpack(
            '!H',
            self.raw_data[
                query_type_position:
                query_type_position + 2
            ]
        )[0]
