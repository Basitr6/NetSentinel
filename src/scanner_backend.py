import yaml
import scapy.all as scapy
import requests
import socket
import logging
import concurrent.futures  # NEW: For high-speed multi-threading

# Set up professional logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')

class NetworkScanner:
    def __init__(self, known_macs=None):
        self.vendor_cache = {} 
        self.known_macs = known_macs if known_macs else []
        self.ports_to_check = [22, 80, 443, 3389] 
        
        # Load the YAML configuration file
        try:
            with open("config/settings.yaml", "r") as file:
                config = yaml.safe_load(file)
                security_config = config.get('security', {})
                self.known_macs = security_config.get('known_macs', self.known_macs)
                self.ports_to_check = security_config.get('scan_ports', self.ports_to_check)
                logging.info(f"Loaded {len(self.known_macs)} authorized devices from config.")
        except FileNotFoundError:
            logging.warning("settings.yaml not found. Using default ports and disabling rogue device detection.")
        except Exception as e:
            logging.error(f"Error reading config file: {e}")

    def get_vendor(self, mac_address):
        oui = mac_address[:8].upper()
        if oui in self.vendor_cache:
            return self.vendor_cache[oui]
        try:
            url = f"https://api.macvendors.com/{mac_address}"
            response = requests.get(url, timeout=2)
            if response.status_code == 200:
                self.vendor_cache[oui] = response.text
                return response.text
        except requests.RequestException:
            pass
        return "Unknown Vendor"

    def get_hostname(self, ip_address):
        try:
            socket.setdefaulttimeout(0.5) 
            return socket.gethostbyaddr(ip_address)[0]
        except (socket.herror, socket.timeout):
            return "Hidden/Unknown"

    def scan_ports(self, ip_address):
        open_ports = []
        for port in self.ports_to_check:
            syn_packet = scapy.IP(dst=ip_address)/scapy.TCP(dport=port, flags="S")
            response = scapy.sr1(syn_packet, timeout=0.2, verbose=False)
            
            if response and response.haslayer(scapy.TCP):
                if response.getlayer(scapy.TCP).flags == 0x12:
                    open_ports.append(port)
                    rst_packet = scapy.IP(dst=ip_address)/scapy.TCP(dport=port, flags="R")
                    scapy.send(rst_packet, verbose=False)
        return open_ports

    def detect_arp_spoofing(self, results):
        mac_seen = {}
        for device in results:
            mac = device['mac']
            ip = device['ip']
            if mac in mac_seen:
                logging.warning(f"SECURITY ALERT: ARP Spoofing! MAC {mac} claims IP {ip} AND {mac_seen[mac]}")
                device['alert'] = "ARP_SPOOF_SUSPECT"
            else:
                mac_seen[mac] = ip

    def _process_single_device(self, element):
        """NEW: A helper function that handles a single device so we can run it in a thread."""
        ip_addr = element[1].psrc
        mac_addr = element[1].hwsrc
        
        is_rogue = mac_addr not in self.known_macs if self.known_macs else False
        open_ports = self.scan_ports(ip_addr)
        
        return {
            "ip": ip_addr, 
            "mac": mac_addr, 
            "vendor": self.get_vendor(mac_addr),
            "name": self.get_hostname(ip_addr),
            "open_ports": open_ports,         
            "is_rogue": is_rogue,             
            "alert": None
        }

    def scan(self, ip_range):
        logging.info(f"Initiating NetSentinel sweep on {ip_range}...")
        try:
            # 1. Network Discovery (ARP Ping)
            arp_request = scapy.ARP(pdst=ip_range)
            broadcast = scapy.Ether(dst="ff:ff:ff:ff:ff:ff")
            answered_list = scapy.srp(broadcast/arp_request, timeout=2, verbose=False)[0]

            results = []
            
            # 2. NEW: Multi-Threaded Deep Packet Inspection
            # This launches up to 15 threads simultaneously to blast through the port scanning
            with concurrent.futures.ThreadPoolExecutor(max_workers=15) as executor:
                # Map the devices to the worker threads
                results = list(executor.map(self._process_single_device, answered_list))
            
            # 3. Post-Scan Analysis
            self.detect_arp_spoofing(results)
            
            logging.info(f"Sweep complete. Discovered {len(results)} active devices.")
            return results

        except PermissionError:
            logging.error("Permission denied. Scapy requires administrative privileges.")
            return []
        except Exception as e:
            logging.error(f"NetSentinel Backend Error: {e}")
            return []