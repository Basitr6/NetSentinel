import customtkinter as ctk
import threading
import socket
import csv
import os
from datetime import datetime
from tkinter import messagebox
from src.scanner_backend import NetworkScanner 

# CONFIGURATION
ctk.set_appearance_mode("Dark") # Defaulting to Dark Mode for a "Security" feel
ctk.set_default_color_theme("green") 

class NetworkScannerApp(ctk.CTk):
    def __init__(self):
        super().__init__()
        
        # Initialing the advanced NetSentinel backend
        self.scanner = NetworkScanner()
        self.last_results = []  

        self.title("NetSentinel - Network Security Monitor")
        self.geometry("1200x800") # Made slightly wider to fit security data
        
        self.create_header()
        self.create_main_area()

    def create_header(self):
        self.header_frame = ctk.CTkFrame(self, height=80, corner_radius=0, fg_color=("white", "#1a1a1a"))
        self.header_frame.pack(fill="x")
        
        self.title_label = ctk.CTkLabel(
            self.header_frame, 
            text="NetSentinel", 
            font=("Arial", 24, "bold"),
            text_color=("#14A800", "#00e676")
        )
        self.title_label.pack(side="left", padx=30, pady=20)

        self.subtitle_label = ctk.CTkLabel(
            self.header_frame, 
            text="Integrity & Threat Telemetry", 
            font=("Arial", 14),
            text_color=("gray", "#b0bec5")
        )
        self.subtitle_label.pack(side="left", pady=24)

    def create_main_area(self):
        self.main_card = ctk.CTkFrame(self, corner_radius=15, fg_color=("white", "#2b2b2b"))
        self.main_card.pack(fill="both", expand=True, padx=30, pady=30)

        # Controls
        self.control_frame = ctk.CTkFrame(self.main_card, fg_color="transparent")
        self.control_frame.pack(fill="x", padx=20, pady=20)

        self.ip_entry = ctk.CTkEntry(self.control_frame, width=300, height=40, font=("Arial", 14))
        self.ip_entry.pack(side="left", padx=(0, 15))
        self.auto_fill_ip()

        self.scan_button = ctk.CTkButton(
            self.control_frame, text="Security Sweep", command=self.start_scan_thread,
            font=("Arial", 14, "bold"), height=40, width=150, corner_radius=20
        )
        self.scan_button.pack(side="left", padx=(0, 10))

        self.export_button = ctk.CTkButton(
            self.control_frame, text="Export Audit Log", command=self.export_data,
            font=("Arial", 14, "bold"), height=40, width=150, corner_radius=20,
            fg_color=("#3B8ED0", "#1f6aa5"), hover_color=("#36719F", "#144870") 
        )
        self.export_button.pack(side="left")

        self.status_label = ctk.CTkLabel(self.control_frame, text="System Ready", font=("Arial", 12))
        self.status_label.pack(side="right", padx=15)

        # Updated Results List Header to include Ports and Status
        self.table_header = ctk.CTkFrame(self.main_card, height=40, fg_color=("#F9F9F9", "#333333"))
        self.table_header.pack(fill="x", padx=20, pady=(10,0))

        headers = [
            ("IP ADDRESS", 130), ("DEVICE NAME", 150), 
            ("MAC ADDRESS", 150), ("VENDOR", 150), 
            ("OPEN PORTS", 120), ("SECURITY STATUS", 200)
        ]
        
        for text, width in headers:
            ctk.CTkLabel(
                self.table_header, text=text, width=width, anchor="w", 
                font=("Arial", 11, "bold"), text_color=("gray", "#bdbdbd")
            ).pack(side="left", padx=5)

        self.results_frame = ctk.CTkScrollableFrame(self.main_card, fg_color="transparent")
        self.results_frame.pack(fill="both", expand=True, padx=20, pady=10)

    def auto_fill_ip(self):
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(("8.8.8.8", 80))
            local_ip = s.getsockname()[0]
            s.close()
            ip_parts = local_ip.split('.')
            self.ip_entry.insert(0, f"{ip_parts[0]}.{ip_parts[1]}.{ip_parts[2]}.1/24")
        except:
            self.ip_entry.insert(0, "192.168.1.1/24")

    def start_scan_thread(self):
        ip = self.ip_entry.get()
        if not ip: return
        
        self.scan_button.configure(state="disabled", text="Analyzing...")
        self.export_button.configure(state="disabled") 
        self.status_label.configure(text="Performing Deep Packet Inspection...")
        
        for widget in self.results_frame.winfo_children(): widget.destroy()

        thread = threading.Thread(target=self.run_backend_scan, args=(ip,), daemon=True)
        thread.start()

    def run_backend_scan(self, ip):
        results = self.scanner.scan(ip)
        self.last_results = results 
        self.after(0, self.display_results, results)

    def display_results(self, results):
        for client in results:
            self.add_row(client)
        
        self.scan_button.configure(state="normal", text="Security Sweep")
        self.export_button.configure(state="normal")
        self.status_label.configure(text=f"Telemetry gathered for {len(results)} endpoints.")

    def add_row(self, device):
        """Builds a UI row with dynamic color-coding based on threat level."""
        row = ctk.CTkFrame(self.results_frame, height=50, fg_color=("white", "#424242"))
        row.pack(fill="x", pady=4)
        
        # Determing The Security Status & Color
        status_text = "Verified"
        text_color = ("black", "white")
        dot_color = ("#14A800", "#00e676") # Green

        if device.get('alert') == "ARP_SPOOF_SUSPECT":
            status_text = "CRITICAL: ARP SPOOFING"
            text_color = ("#D32F2F", "#EF5350") # Red
            dot_color = ("#D32F2F", "#EF5350")
        elif device.get('is_rogue'):
            status_text = "WARNING: Rogue Device"
            text_color = ("#F57C00", "#FFB74D") # Orange
            dot_color = ("#F57C00", "#FFB74D")

        # Formating The Open Ports
        ports_str = ", ".join(map(str, device.get('open_ports', []))) if device.get('open_ports') else "None"

        # Building the Row
        ctk.CTkLabel(row, text="●", text_color=dot_color, width=30).pack(side="left")
        ctk.CTkLabel(row, text=device['ip'], width=130, anchor="w", font=("Arial", 13, "bold")).pack(side="left", padx=5)
        
        name_color = text_color if "Unknown" not in device['name'] else ("gray", "gray")
        ctk.CTkLabel(row, text=device['name'][:18], width=150, anchor="w", text_color=name_color, font=("Arial", 13)).pack(side="left", padx=5)
        
        ctk.CTkLabel(row, text=device['mac'], width=150, anchor="w").pack(side="left", padx=5)
        ctk.CTkLabel(row, text=device['vendor'][:18], width=150, anchor="w", font=("Arial", 12, "italic")).pack(side="left", padx=5)
        
        # Security Data Columns
        ctk.CTkLabel(row, text=ports_str, width=120, anchor="w", font=("Arial", 12, "bold")).pack(side="left", padx=5)
        ctk.CTkLabel(row, text=status_text, width=200, anchor="w", text_color=text_color, font=("Arial", 12, "bold")).pack(side="left", padx=5)

    def export_data(self):
        if not self.last_results:
            messagebox.showwarning("No Data", "Please run a security sweep first!")
            return

        try:
            # Routing to the reports folder
            os.makedirs("reports", exist_ok=True)
            timestamp = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
            filename = os.path.join("reports", f"NetSentinel_Audit_{timestamp}.csv")
            
            with open(filename, mode='w', newline='', encoding='utf-8') as file:
                writer = csv.writer(file)
                
                writer.writerow(["IP Address", "Device Name", "MAC Address", "Vendor", "Open Ports", "Security Alert", "Is Rogue"])
                
                for device in self.last_results:
                    ports_str = "|".join(map(str, device.get('open_ports', [])))
                    writer.writerow([
                        device['ip'], device['name'], device['mac'], 
                        device['vendor'], ports_str, device.get('alert', 'None'), device.get('is_rogue', False)
                    ])
            
            messagebox.showinfo("Success", f"Audit Log saved securely.\n\nFile: {filename}")
            os.system(f'explorer /select,"{os.path.abspath(filename)}"')

        except Exception as e:
            messagebox.showerror("Error", f"Could not save file: {e}")

if __name__ == "__main__":
    app = NetworkScannerApp()
    app.mainloop()