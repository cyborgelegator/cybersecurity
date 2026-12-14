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
* **Find TCP Connect Scans:** `tcp.flags.syn == 1 && tcp.flags.ack == 0 && tcp.window_size > 1024`
* **Find TCP SYN (Half-Open) Scans:** `tcp.flags.syn == 1 && tcp.flags.ack == 0 && tcp.window_size <= 1024`
* **Find UDP Scans (ICMP Port Unreachable responses):** `icmp.type == 3 && icmp.code == 3`

## 8. Hostname, MAC & IP Discovery

### DHCP (IP, MAC & Client Hostname)
* **DHCP packets containing Client Hostname (Option 12):** `dhcp.option.hostname`
* **Filter by specific DHCP Hostname:** `dhcp.option.hostname contains "DESKTOP"`
* **DHCP Client MAC Address (chaddr):** `dhcp.hw.mac_addr == 00:11:22:33:44:55`
* **DHCP Offer / ACK (shows assigned IP, lease & MAC):** `dhcp.option.dhcp == 2 || dhcp.option.dhcp == 5`

### NetBIOS & LLMNR (Windows Hostnames & IPs)
* **NetBIOS Name Service (NBNS) packets:** `nbns`
* **Filter by NetBIOS Name:** `nbns.name contains "WORKSTATION"`
* **NetBIOS Datagram Service (Browser announcements / OS & hostname):** `nbdgm`
* **LLMNR Queries & Responses (local name-to-IP resolution):** `llmnr`
* **Filter by LLMNR Hostname:** `llmnr.qry.name contains "HOST"`

### Kerberos (Active Directory Hostnames, Usernames & IPs)
* **All Kerberos traffic:** `kerberos`
* **Kerberos AS-REQ / TGS-REQ (shows client username & realm):** `kerberos.msg_type == 10 || kerberos.msg_type == 12`
* **Filter by Kerberos Client / Machine Name (`$`) or User:** `kerberos.CNameString`
* **Find Machine Account Hostnames in Kerberos:** `kerberos.CNameString contains "$"`
* **Filter by Kerberos Service / Server SPN:** `kerberos.SNameString`

### SMB / NTLM & Local Discovery (mDNS, ARP, CDP/LLDP)
* **NTLM Authentication (reveals NetBIOS domain, hostname & username):** `ntlmssp.auth.hostname`
* **SMB Session Setup (contains NTLM host & domain info):** `smb2.cmd == 1`
* **mDNS / Bonjour (Apple/Linux `.local` hostnames & IPs):** `mdns`
* **ARP IP-to-MAC Mapping (Sender IP / MAC):** `arp.src.proto_ipv4 == 192.168.1.10` or `arp.src.hw_mac == 00:11:22:33:44:55`
* **Switch/Router Neighbor Discovery (Device ID, Port & Management IP):** `cdp || lldp`

## 9. Bad & Anomalous Traffic Detection by Protocol

### HTTP & TLS Anomalies (C2, Exfiltration, Web Attacks)
* **Suspicious / Scripted User-Agents:** `http.user_agent matches "(?i)curl|wget|python|powershell|sqlmap|nikto|nmap|masscan"`
* **Empty or Missing User-Agent:** `http.request && !http.user_agent`
* **Direct-to-IP HTTP Requests (No Domain / Common in C2):** `http.host matches "^[0-9]{1,3}\\.[0-9]{1,3}\\.[0-9]{1,3}\\.[0-9]{1,3}(:[0-9]+)?$"`
* **HTTP Traffic on Non-Standard Ports:** `http && !(tcp.port in {80 8080 8000 8888})`
* **Directory Traversal / Injection Patterns in URI:** `http.request.uri matches "(?i)(\\.\\./|union.*select|<script|cmd=|exec\\(|/etc/passwd)"`
* **Large HTTP POST Payloads (Potential Data Exfiltration):** `http.request.method == "POST" && http.content_length > 100000`
* **Unencrypted Basic Auth or Credentials in URL:** `http.authorization contains "Basic" || http.request.uri matches "(?i)(pass|pwd|password|token|secret)="`
* **Deprecated / Insecure TLS Versions (SSLv3, TLS 1.0, TLS 1.1):** `tls.handshake.version < 0x0303`
* **TLS Alerts / Handshake Failures:** `tls.alert_message`

### DNS Anomalies (Tunneling, DGA, Amplification)
* **Unusually Long DNS Queries (DNS Tunneling / Exfiltration):** `dns.qry.name.len > 50`
* **High-Volume TXT, NULL, or ANY Record Queries (Tunneling / Amplification):** `dns.qry.type in {10 16 255}`
* **Large DNS Responses (Amplification or Payload Delivery):** `dns.flags.response == 1 && udp.length > 512`
* **NXDOMAIN Spikes (Domain Generation Algorithms / Misconfigured Malware):** `dns.flags.rcode == 3`
* **DNS SERVFAIL or REFUSED Errors:** `dns.flags.rcode in {2 5}`
* **DNS Traffic to Unauthorized External Resolvers:** `dns && !(ip.addr in {192.168.1.1 8.8.8.8 1.1.1.1})` *(replace with your allowed DNS server IPs)*

### NBNS & LLMNR Anomalies (Responder / Poisoning Attacks)
* **NBNS Name Registration / Conflict / Spoofing Responses:** `nbns.flags.response == 1`
* **NBNS Query Floods (Broadcast Name Resolution Storm):** `nbns.flags.response == 0 && ip.dst == 192.168.1.255` *(adjust broadcast IP for your subnet)*
* **LLMNR Poisoning Detection (Responses from Rogue Hosts):** `llmnr.flags.response == 1`
* **WPAD Poisoning Attempts via NBNS or LLMNR:** `nbns.name contains "WPAD" || llmnr.qry.name contains "WPAD"`

### DHCP Anomalies (Rogue Servers & Starvation Attacks)
* **Detect Rogue DHCP Servers (All DHCP Offers & ACKs):** `dhcp.option.dhcp == 2 || dhcp.option.dhcp == 5`
* **DHCP Offers from Unauthorized Server IPs:** `dhcp.option.dhcp == 2 && !(ip.src == 192.168.1.1)` *(replace with legitimate DHCP server IP)*
* **DHCP Starvation Attack (Rapid DHCP Discover Floods):** `dhcp.option.dhcp == 1`
* **DHCP NAK Packets (Rejected Leases / Misconfiguration):** `dhcp.option.dhcp == 6`

### ARP & Layer 2 Anomalies (MITM & Spoofing)
* **ARP Spoofing / Duplicate IP Detection:** `arp.duplicate-address-detected || arp.duplicate-address-frame`
* **Unsolicited ARP Replies (Potential ARP Cache Poisoning):** `arp.opcode == 2 && eth.dst != ff:ff:ff:ff:ff:ff`
* **STP Topology Changes (Rogue Bridge / Root Hijack):** `stp.flags.tc == 1`

### SMB, Kerberos & ICMP Anomalies (Lateral Movement & Tunneling)
* **SMB Failed Logins (`STATUS_LOGON_FAILURE`):** `smb2.nt_status == 0xc000006d`
* **SMB Access Denied (`STATUS_ACCESS_DENIED`):** `smb2.nt_status == 0xc0000022`
* **SMB v1 Traffic (Deprecated / EternalBlue Risk):** `smb && !smb2`
* **Kerberos Error Codes (Pre-Auth Failed, Clock Skew, Brute Force):** `kerberos.error_code`
* **Kerberoasting Indicator (RC4 Encryption Type 23 in TGS-REQ):** `kerberos.msg_type == 12 && kerberos.etype == 23`
* **Oversized ICMP Payloads (ICMP Tunneling / Data Exfiltration):** `icmp && data.len > 64`
* **Invalid / Malformed TCP Flag Combinations (Xmas, Null, SYN+FIN Scans):** `(tcp.flags == 0x029) || (tcp.flags == 0x000) || (tcp.flags.syn == 1 && tcp.flags.fin == 1)`
