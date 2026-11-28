from scapy.all import (
    sniff, send, IP, UDP, DNS, DNSRR
)

REFLECTOR_IP = "10.0.1.1"
INTERFACE = "r0"

def handle_dns(packet):

    if not (IP in packet and UDP in packet and DNS in packet):
        return

    if packet[UDP].dport != 53:
        return

    dns = packet[DNS]

    if dns.qr != 0 or dns.qd is None:
        return

    source_ip = packet[IP].src
    source_port = packet[UDP].sport

    qname = dns.qd.qname

    print(f"DNS query received from {source_ip}")
    print(f"Requested domain: {qname}")

    # Generate a larger DNS TXT response
    answer = DNSRR(
        rrname=qname,
        type="TXT",
        ttl=60,
        rdata="A" * 200
    )

    response = (
        IP(src=REFLECTOR_IP, dst=source_ip) /
        UDP(sport=53, dport=source_port) /
        DNS(
            id=dns.id,
            qr=1,
            aa=1,
            rd=dns.rd,
            ra=1,
            qd=dns.qd,
            an=answer,
            ancount=1
        )
    )

    send(response, verbose=False)

    print(f"DNS response sent to {source_ip}")
    print("-" * 40)


print("DNS Reflector started on 10.0.1.1:53")
print("Listening for DNS queries...")

sniff(
    iface=INTERFACE,
    filter="udp dst port 53",
    prn=handle_dns,
    store=False
)
