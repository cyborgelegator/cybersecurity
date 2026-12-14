# Essential Wireshark Display Filters

## 1. IP & Host Filtering
* **Specific IP (Source or Destination):** `ip.addr == 192.168.1.1`
* **Source IP only:** `ip.src == 192.168.1.1`
* **Destination IP only:** `ip.dst == 192.168.1.1`
* **Subnet / CIDR Range:** `ip.addr == 192.168.1.0/24`
* **Exclude a specific IP:** `!(ip.addr == 192.168.1.1)`
* **Traffic between two specific hosts:** `ip.addr == 192.168.1.1 && ip.addr == 192.168.1.2`
* **IPv6 Traffic only:** `ipv6`

## 2. Ports & Transport Protocols (TCP / UDP)
* **Specific TCP Port (Src or Dst):** `tcp.port == 443`
* **Specific Destination Port:** `tcp.dstport == 80`
* **Specific UDP Port:** `udp.port == 53`
* **Port Range:** `tcp.port >= 1024 && tcp.port <= 65535`
* **Multiple Ports (using `in` operator):** `tcp.port in {80 443 8080}`

## 3. TCP Flags & Troubleshooting
* **TCP SYN (Connection Initiation):** `tcp.flags.syn == 1 && tcp.flags.ack == 0`
* **TCP SYN-ACK (Connection Response):** `tcp.flags.syn == 1 && tcp.flags.ack == 1`
* **TCP RST (Reset / Abrupt Termination):** `tcp.flags.reset == 1`
* **TCP FIN (Graceful Termination):** `tcp.flags.fin == 1`
* **TCP Retransmissions (Network/Packet loss indicator):** `tcp.analysis.retransmission`
* **Duplicate ACKs:** `tcp.analysis.duplicate_ack`
* **Zero Window (Receiver buffer full):** `tcp.analysis.zero_window`
* **Follow a specific TCP conversation:** `tcp.stream eq 0` *(change `0` to target stream index)*

## 4. Common Application Protocols

### HTTP & HTTPS (TLS)
* **All HTTP traffic:** `http`
* **HTTP GET requests only:** `http.request.method == "GET"`
* **HTTP POST requests only:** `http.request.method == "POST"`
* **HTTP Error Responses (4xx and 5xx):** `http.response.code >= 400`
* **Filter by HTTP Hostname:** `http.host contains "example.com"`
* **TLS/SSL Handshake (Client Hello - useful for SNI inspection):** `tls.handshake.type == 1`
* **Filter HTTPS by Server Name (SNI):** `tls.handshake.extensions_server_name contains "example.com"`

### DNS
* **All DNS traffic:** `dns`
* **DNS Queries only:** `dns.flags.response == 0`
* **DNS Responses only:** `dns.flags.response == 1`
* **Filter by Domain Name:** `dns.qry.name contains "google.com"`
* **DNS Errors (e.g., NXDOMAIN):** `dns.flags.rcode != 0`

### DHCP & ARP
* **All DHCP traffic:** `dhcp` *(or `bootp` in older Wireshark versions)*
* **All ARP traffic:** `arp`
* **ARP Requests only:** `arp.opcode == 1`
* **ARP Replies only:** `arp.opcode == 2`
* **Gratuitous ARP (IP conflict detection):** `arp.duplicate-address-detected`

### ICMP (Ping / Traceroute)
* **All ICMP traffic:** `icmp`
* **Ping Requests (Echo Request):** `icmp.type == 8`
* **Ping Replies (Echo Reply):** `icmp.type == 0`
* **Destination Unreachable:** `icmp.type == 3`

## 5. Payload & String Searching
* **Search TCP payload for ASCII string:** `tcp contains "password"`
* **Search HTTP traffic for string:** `http contains "login"`
* **Case-insensitive regex search (using `matches`):** `http.user_agent matches "(?i)curl|python|wget"`
* **Filter by MAC Address:** `eth.addr == 00:11:22:33:44:55`

## 6. Noise Reduction
* **Hide common broadcast/multicast noise:** `!(arp or dns or icmp or stp or lldp or cdp or ssdp or mdns)`

## 7. Network & Port Scan Detection
* **Find TCP Connect Scans:** `tcp.flags.syn == 1 && tcp.flags.ack ==
