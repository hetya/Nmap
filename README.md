# 📌 Overview

**FT_Nmap** is a custom implementation of Nmap (Network Mapper), a powerful open-source tool used for network discovery and security auditing.
We craft and sends custom TCP/UDP packets with specific flag configurations and analyzes the responses returned by target hosts. By inspecting these responses, FT_Nmap determines the state of network ports.

Possible port states include:
- **Open**
- **Closed**
- **Filtered**

FT_Nmap performs these scans using **raw sockets**, enabling direct control over packet headers and scanning behavior.

## 🧠 Scanning Techniques
| Scan Type | Description                               |
| --------- | ----------------------------------------- |
| SYN       | Sends SYN packet, waits for SYN-ACK       |
| NULL      | Sends packet with no flags                |
| FIN       | Sends packet with FIN flag                |
| XMAS      | Sends FIN, PSH, URG flags                 |
| ACK       | Used to map firewall rules                |
| UDP       | Sends UDP packet, waits for ICMP response |

Each technique interacts differently with the service and firewall configurations, providing multiple strategies for detecting port states.

## ⚙️ Options
| Option             | Description                                                                   |
| ------------------ | ----------------------------------------------------------------------------- |
| `-h`               | Display the help screen                                                       |
| `-p`               | Ports to scan (e.g. `1-10`, `1,2,3`, `1,5-15`). Default: first **1024** ports |
| `--ip=IP`          | Target IP address in dotted notation                                          |
| `--file=FILE`      | File containing a list of IP addresses to scan                                |
| `--speedup=THREAD` | Number of threads used for parallel scanning                                  |
| `--scan=SCAN`      | Scan type: `SYN`, `NULL`, `FIN`, `XMAS`, `ACK`, `UDP`                         |



## 🛠️ Requirement & Compilation
Requirements:
- Linux environment
- Root privileges (required for raw sockets)
- `gcc`
- `pthread` library
- `pcap` library

Compilation :
``` Shell
make
```



## 🚀 Usage
``` Shell
 ./ft_nmap [options] <target>
```

Example :
``` Shell
Example:
./ft_nmap google.com --speedup 6
```

## 🔐 Why Raw Sockets?

FT_Nmap relies on raw sockets to build and send custom packets rather than using the operating system's standard networking calls such as `connect()`.

This approach enables:
- Half-open scanning
- Custom TCP flag manipulation
- Firewall and filtering analysis

Because raw sockets operate at a lower level of the networking stack than standard OS networking abstractions, **root privileges** are required to run the scanner.
