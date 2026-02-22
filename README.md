# NetSentinel: Network Security & Integrity Monitor

NetSentinel is an advanced, multi threaded network telemetry and security auditing tool.Built with Python and Scapy, it moves beyond basic ICMP ping sweeps by performing **Deep Packet Inspection (DPI)** at Layer 4 and actively monitoring Layer 2 for common local area network vulnerabilities.

It is designed with a professional architecture, separating the telemetry backend, the graphical user interface, and the configuration state.

## Key Features

* **Deep Packet Inspection (DPI):** Utilizes `Scapy` to manually craft and send TCP SYN packets, mapping exposed vulnerable ports (SSH, HTTP, RDP) without relying on external heavy tools like Nmap.
* **Intrusion & Threat Detection:** * **ARP Spoofing Detection:** Actively monitors the network state to identify if a single MAC address is attempting to hijack multiple IP addresses (Man-in-the-Middle attacks).
  * **Rogue Device Flagging:** Compares live network MAC addresses against a dynamically loaded YAML allowlist to instantly highlight unauthorized hardware.
* **API Rate-Limit Caching:** Implements an intelligent local caching mechanism for the MacVendors API to drastically improve scan times and prevent IP blocking during continuous sweeps.
* **Enterprise Reporting:** Generates timestamped, structured CSV audit logs and routes them to a dedicated `/reports` directory for compliance tracking.
* **Asynchronous GUI:** Built with `CustomTkinter`, the UI runs on a separate thread from the packet sniffing engine to ensure the dashboard remains responsive during heavy network loads.

## 🏗️ Project Architecture

```text
WATCHDOG/
├── config/
│   └── settings.yaml        # Defines approved devices and custom port rules
├── reports/                 # Secure directory for generated CSV audit logs
├── src/
│   ├── scanner_backend.py   # The Layer 2/4 Scapy packet manipulation engine
│   └── scanner_ui.py        # The threaded CustomTkinter dashboard
├── .gitignore               
├── requirements.txt         
└── README.md