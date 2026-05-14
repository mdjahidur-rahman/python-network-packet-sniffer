# # python -m venv venv
# # venv\Scripts\activate
# # 192.168.56.1
# # 192.168.2.80


import socket
import datetime
import sys

from ipv4 import IPv4 # type: ignore
from tcp import TCP # type: ignore
from udp import UDP # type: ignore
from icmp import ICMP # type: ignore
from dns import DNS

# ==========================================
# Protocol Constants
# ==========================================

TCP_PROTOCOL = 6
UDP_PROTOCOL = 17
ICMP_PROTOCOL = 1


# ==========================================
# Choosing Display Filters
# ==========================================

SHOW_TCP = False
SHOW_UDP = True
SHOW_ICMP = True

enabled_protocols = []

if SHOW_TCP:
    enabled_protocols.append("TCP")

if SHOW_UDP:
    enabled_protocols.append("UDP")

if SHOW_ICMP:
    enabled_protocols.append("ICMP")


if enabled_protocols:
    print(
        "Working on:",
        ", ".join(enabled_protocols),
        "Protocols"
    )

else:
    print("No protocols selected")


# ==========================================
# Packet Counter
# ==========================================

packet_count = 0


# ==========================================
# Hex Dump Formatter
# ==========================================

def format_multi_line(data, size=16):

    hex_string = ''

    for i in range(0, len(data), size):

        chunk = data[i:i + size]

        hex_chunk = ' '.join(
            f'{byte:02x}' for byte in chunk
        )

        ascii_chunk = ''.join(
            chr(byte) if 32 <= byte <= 126 else '.'
            for byte in chunk
        )

        hex_string += (
            f'{i:04x}  '
            f'{hex_chunk:<48}  '
            f'{ascii_chunk}\n'
        )

    return hex_string


# ==========================================
# Packet Header Display
# ==========================================

def print_packet_header(packet, packet_count, current_time):

    print("\n" + "=" * 70)
    print(f"Packet #{packet_count} | Time: {current_time}")
    print("=" * 70)

    print("\n<<<<<<<<<<<<<<< IPv4 Packet >>>>>>>>>>>>>>>")

    print("Version:", packet.version)
    print("Header Length:", packet.ihl)
    print("TTL:", packet.ttl)
    print("Protocol:", packet.protocol)
    print("Source IP:", packet.src_ip)
    print("Destination IP:", packet.target_ip)


# ==========================================
# Packet Payload Display
# ==========================================

def display_payload(payload, protocol_name='Unknown'):

    if len(payload) == 0:

        print("\nNo Payload Data")

        print("Reason: This packet is likely a control/acknowledgement packet.")

        return

    print("\nPayload Length:", len(payload))

    print("\nHex Dump:")
    print(format_multi_line(payload[:64]))

    if len(payload) <= 5:
        print("\nPayload is 5 byte only.")
        print("Likely control byte, padding, or protocol signal.")

    try:

        decoded_payload = payload.decode(errors='ignore')

        if decoded_payload.strip():

            print("\nPayload Data:")
            print(decoded_payload[:200])

        else:

            print("\nPayload exists but is not printable text.")

            print("Possible Reasons:")

            print("- Encrypted traffic (HTTPS/TLS)")
            print("- Binary protocol data")
            print("- Compressed payload")

    except:

        print("\nPayload could not be decoded.")

        print("Possible binary or encrypted data.")


# ==========================================
# Detect Active Network Interface
# ==========================================

s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)

s.connect(("8.8.8.8", 80))

host = s.getsockname()[0]

print("\nActive Interface IP:", host)



user_input = input(
    "\nStart listening for packets? (yes/no): "
).lower()


if user_input == "yes":
    print("\nListening for packets...\n")

else:
    print("\nExiting program...")
    sys.exit()



# ==========================================
# Create Raw Socket
# ==========================================

conn = socket.socket(
    socket.AF_INET,
    socket.SOCK_RAW,
    socket.IPPROTO_IP
)

conn.bind((host, 0))

conn.setsockopt(
    socket.IPPROTO_IP,
    socket.IP_HDRINCL,
    1
)

conn.ioctl(
    socket.SIO_RCVALL,
    socket.RCVALL_ON
)


# ==========================================
# Main Packet Capture Loop
# ==========================================

try:

    while True:

        raw_data, addr = conn.recvfrom(65535)

        packet_count += 1

        current_time = (
            datetime.datetime.now()
            .strftime("%H:%M:%S")
        )

        packet = IPv4(raw_data)

        # ======================================
        # TCP
        # ======================================

        if packet.protocol == TCP_PROTOCOL and SHOW_TCP:

            print_packet_header(
                packet,
                packet_count,
                current_time
            )

            tcp = TCP(
                raw_data[packet.ihl * 4:]
            )

            print("\n<<<<<<<<<<<<<<< TCP Packet >>>>>>>>>>>>>>>")

            print("Source Port:", tcp.src_port)
            print("Destination Port:", tcp.dest_port)

            print("Sequence:", tcp.sequence)
            print("Acknowledgement:", tcp.acknowledgement)

            print("Data Offset:", tcp.data_offset)

            print("Window Size:", tcp.window)

            print("\n<<<<<<<<<<<<<<< TCP Flags >>>>>>>>>>>>>>>")

            print("SYN:", tcp.syn)
            print("ACK:", tcp.ack)
            print("FIN:", tcp.fin)
            print("RST:", tcp.rst)
            print("PSH:", tcp.psh)
            print("URG:", tcp.urg)

            # ==================================
            # HTTPS Detection
            # ==================================

            if tcp.src_port == 443 or tcp.dest_port == 443:

                print("\nHTTPS Traffic Detected")

                print("Payload may be encrypted using TLS/SSL.")

            # ==================================
            # Extract Payload
            # ==================================

            payload = raw_data[
                packet.ihl * 4 + tcp.data_offset:
            ]


            # ==================================
            # TCP Payload Logic
            # ==================================

            if tcp.syn == 1 and len(payload) == 0:

                print("\nNo Payload Present.")

                print("Reason: SYN packets are used to initiate TCP connections.")

            elif (
                tcp.ack == 1
                and tcp.psh == 0
                and len(payload) == 0
            ):

                print("\nNo Payload Present.")

                print("Reason: ACK packets only acknowledge received data.")

            elif tcp.fin == 1 and len(payload) == 0:

                print("\nConnection Closing Packet.")

                print("FIN packets usually do not contain application data."
                )

            elif tcp.rst == 1 and len(payload) == 0:

                print("\nTCP Reset Packet.")

                print("Connection was forcefully terminated.")

            else:

                display_payload(payload, 'TCP')


        # ======================================
        # UDP
        # ======================================

        elif packet.protocol == UDP_PROTOCOL and SHOW_UDP:

            print_packet_header(
                packet,
                packet_count,
                current_time
            )

            udp = UDP(
                raw_data[packet.ihl * 4:]
            )

            print("\n<<<<<<<<<<<<<<< UDP Packet >>>>>>>>>>>>>>>")

            print("Source Port:", udp.src_port)
            print("Destination Port:", udp.dest_port)
            print("Length:", udp.length)
            print("Checksum:", udp.checksum)


            # ==================================
            # UDP Service Mapping (Cleaner Design)
            # ==================================

            udp_services = {
                53: ("DNS Traffic", "DNS uses binary encoded queries and responses."),
                67: ("DHCP Server Traffic", "Used to assign IP addresses to clients."),
                68: ("DHCP Client Traffic", "Client requesting IP configuration."),
                123: ("NTP Traffic", "Used for time synchronization."),
                443: ("QUIC / HTTP3 Traffic", "Encrypted UDP-based web traffic.")
            }

            ports = [udp.src_port, udp.dest_port]

            for port in ports:
                if port in udp_services:
                    name, desc = udp_services[port]
                    print(f"\n{name}")
                    print(desc)
                    break


            # ==================================
            # Extract UDP Payload
            # ==================================

            payload = raw_data[packet.ihl * 4 + 8:]

            # ==================================
            # DNS Parsing
            # ==================================

            if udp.src_port == 53 or udp.dest_port == 53:

                try: 

                    dns = DNS(payload)

                    print("\n<<<<<<<<<<<<<<< DNS Query >>>>>>>>>>>>>>>")

                    print("Transaction ID:", hex(dns.transaction_id))

                    print("Requested Domain:", dns.domain_name)

                    print("Query Type:", dns.query_type)
                
                except:
                    print("\nCould not fully parse DNS packet.")


            # ==================================
            # Payload Analysis
            # ==================================

            if len(payload) == 0:

                print("\nNo UDP Payload Present")

            else:

                print("\nPayload Length:", len(payload))

                print("\nHex Dump:")
                print(format_multi_line(payload[:64]))

                try:

                    decoded_payload = payload.decode(errors='ignore')

                    if decoded_payload.strip():

                        print("\nPayload Data:")
                        print(decoded_payload[:200])

                    else:

                        print("\nPayload exists but is not readable text.")

                        print("Possible Reasons:")
                        print("- DNS binary encoding")
                        print("- QUIC/HTTP3 encryption")
                        print("- Streaming/media traffic")
                        print("- Binary application protocol")

                except:

                    print("\nPayload could not be decoded.")
                    print("Likely binary or encrypted UDP data.")


        # ======================================
        # ICMP
        # ======================================

        elif packet.protocol == ICMP_PROTOCOL and SHOW_ICMP:

            print_packet_header(
                packet,
                packet_count,
                current_time
            )

            icmp = ICMP(raw_data[packet.ihl * 4:])

            print("\n<<<<<<<<<<<<<<< ICMP Packet >>>>>>>>>>>>>>>")

            print("Type:", icmp.type)
            print("Code:", icmp.code)
            print("Checksum:", icmp.checksum)

            payload = raw_data[
                packet.ihl * 4 + 8:
            ]
        
            if icmp.type == 8:

                print("\nICMP Echo Request (Ping Request)")

            elif icmp.type == 0:

                print("\nICMP Echo Reply (Ping Reply)")

            display_payload(payload, 'ICMP')


        # ======================================
        # Other Protocols
        # ======================================

        elif packet.protocol != 1 and packet.protocol != 17 and packet.protocol != 6:

            print_packet_header(
                packet,
                packet_count,
                current_time
            )

            print("\nOther Protocol:", packet.protocol)


except KeyboardInterrupt:

    print("\nStopping sniffer...")


finally:

    conn.ioctl(
        socket.SIO_RCVALL,
        socket.RCVALL_OFF
    )