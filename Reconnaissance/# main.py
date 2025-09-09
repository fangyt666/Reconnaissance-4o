import tkinter as tk
import customtkinter as ctk
from modules.tooltip import ToolTip
from modules.save_results import SaveResults
from scripts.shodan_api import shodan_scan, host_info, get_api_key, get_ip_from_domain, scan_single_ip

class ReconX:
    def __init__(self):
        self.window = ctk.CTk()
        self.window.title("ReconX")
        self.window.geometry("800x600")
        
        self.menu_frame = ctk.CTkFrame(self.window)
        self.menu_frame.pack(side="left", fill="y")
        
        self.home_button = ctk.CTkButton(self.menu_frame, text="Home", command=lambda: self.switch_tab("home"))
        self.home_button.pack(pady=10)
        
        self.subdomains_button = ctk.CTkButton(self.menu_frame, text="Subdomains", command=lambda: self.switch_tab("subdomains"))
        self.subdomains_button.pack(pady=10)
        
        self.ports_button = ctk.CTkButton(self.menu_frame, text="Ports", command=lambda: self.switch_tab("ports"))
        self.ports_button.pack(pady=10)
        
        self.asn_button = ctk.CTkButton(self.menu_frame, text="ASN", command=lambda: self.switch_tab("asn"))
        self.asn_button.pack(pady=10)
        
        self.headers_button = ctk.CTkButton(self.menu_frame, text="Headers", command=lambda: self.switch_tab("headers"))
        self.headers_button.pack(pady=10)
        
        self.javascript_button = ctk.CTkButton(self.menu_frame, text="JavaScript", command=lambda: self.switch_tab("javascript"))
        self.javascript_button.pack(pady=10)
        
        self.links_button = ctk.CTkButton(self.menu_frame, text="Links", command=lambda: self.switch_tab("links"))
        self.links_button.pack(pady=10)
        
        self.whois_button = ctk.CTkButton(self.menu_frame, text="WHOIS", command=lambda: self.switch_tab("whois"))
        self.whois_button.pack(pady=10)
        
        self.shodan_button = ctk.CTkButton(self.menu_frame, text="Shodan", command=lambda: self.switch_tab("shodan"))
        self.shodan_button.pack(pady=10)
        
        self.clear_button = ctk.CTkButton(self.menu_frame, text="Clear", command=self.clear_textbox)
        self.clear_button.pack(pady=10)
        
        self.save_button = ctk.CTkButton(self.menu_frame, text="Save", command=self.save_current_results)
        self.save_button.pack(pady=10)
        
        self.stop_button = ctk.CTkButton(self.menu_frame, text="Stop", command=self.stop_scan)
        self.stop_button.pack(pady=10)
        
        self.tabview = ctk.CTkTabview(self.window)
        self.tabview.pack(side="right", fill="both", expand=True)
        
        self.home_label = ctk.CTkLabel(self.tabview.tab("home"), text="Welcome to ReconX")
        self.home_label.pack(pady=20)
        
        self.subdomain_tree = ctk.CTkTreeview(self.tabview.tab("subdomains"))
        self.subdomain_tree.pack(fill="both", expand=True)
        
        self.ports_tree = ctk.CTkTreeview(self.tabview.tab("ports"))
        self.ports_tree.pack(fill="both", expand=True)
        
        self.asn_tree = ctk.CTkTreeview(self.tabview.tab("asn"))
        self.asn_tree.pack(fill="both", expand=True)
        
        self.headers_tree = ctk.CTkTreeview(self.tabview.tab("headers"))
        self.headers_tree.pack(fill="both", expand=True)
        
        self.javascript_tree = ctk.CTkTreeview(self.tabview.tab("javascript"))
        self.javascript_tree.pack(fill="both", expand=True)
        
        self.links_tree = ctk.CTkTreeview(self.tabview.tab("links"))
        self.links_tree.pack(fill="both", expand=True)
        
        self.whois_tree = ctk.CTkTreeview(self.tabview.tab("whois"))
        self.whois_tree.pack(fill="both", expand=True)
        
        self.shodan_tree = ctk.CTkTreeview(self.tabview.tab("shodan"))
        self.shodan_tree.pack(fill="both", expand=True)
        
        self.progress_bar = ctk.CTkProgressBar(self.window)
        self.progress_bar.pack(side="bottom", fill="x")
        
        self.progress_label = ctk.CTkLabel(self.window, text="Progress")
        self.progress_label.pack(side="bottom")
        
        self.is_scanning = False
        self.waiting_frames = []
        
        self.window.mainloop()
    
    def switch_tab(self, tab_name):
        self.tabview.select(tab_name)
    
    def clear_textbox(self):
        selected_tab = self.tabview.get()
        if selected_tab == "subdomains":
            self.subdomain_tree.delete(*self.subdomain_tree.get_children())
        elif selected_tab == "ports":
            self.ports_tree.delete(*self.ports_tree.get_children())
        elif selected_tab == "asn":
            self.asn_tree.delete(*self.asn_tree.get_children())
        elif selected_tab == "headers":
            self.headers_tree.delete(*self.headers_tree.get_children())
        elif selected_tab == "javascript":
            self.javascript_tree.delete(*self.javascript_tree.get_children())
        elif selected_tab == "links":
            self.links_tree.delete(*self.links_tree.get_children())
        elif selected_tab == "whois":
            self.whois_tree.delete(*self.whois_tree.get_children())
        elif selected_tab == "shodan":
            self.shodan_tree.delete(*self.shodan_tree.get_children())
        self.progress_label.configure(text="Progress")
    
    def save_current_results(self):
        selected_tab = self.tabview.get()
        save_results = SaveResults(self.save_results_var, self.entry, self.shodan_tree, self.subdomain_tree, self.ports_tree, self.asn_tree, self.headers_tree, self.javascript_tree, self.links_tree, self.whois_tree)
        if selected_tab == "subdomains":
            save_results.save_scan_results("subdomains", self.subdomain_tree)
        elif selected_tab == "ports":
            save_results.save_scan_results("ports", self.ports_tree)
        elif selected_tab == "asn":
            save_results.save_scan_results("asn", self.asn_tree)
        elif selected_tab == "headers":
            save_results.save_scan_results("headers", self.headers_tree)
        elif selected_tab == "javascript":
            save_results.save_scan_results("javascript", self.javascript_tree)
        elif selected_tab == "links":
            save_results.save_scan_results("links", self.links_tree)
        elif selected_tab == "whois":
            save_results.save_scan_results("whois", self.whois_tree)
        elif selected_tab == "shodan":
            save_results.save_scan_results("shodan", self.shodan_tree)
    
    def stop_scan(self):
        self.is_scanning = False
    
    def animate_waiting(self):
        pass
    
    def asn_thread(self):
        pass
    
    def check_selected(self):
        pass
    
    def download_script(self, base_url, script_url):
        pass
    
    def format_complex_value(self, value):
        pass
    
    def get_asn_info(self):
        pass
    
    def get_headers(self):
        pass
    
    def get_javascript_files(self):
        pass
    
    def get_links(self):
        pass
    
    def get_subdomains(self):
        pass
    
    def headers_thread(self):
        pass
    
    def is_valid_domain(self, domain):
        pass
    
    def javascript_thread(self):
        pass
    
    def links_thread(self):
        pass
    
    def ports_thread(self):
        pass
    
    def process_link(self, link):
        pass
    
    def process_subdomain(self, subdomain):
        pass
    
    def process_whois_data(self, key, value):
        pass
    
    def scan_port(self, host, port):
        pass
    
    def scan_ports(self):
        pass
    
    def shodan(self):
        pass
    
    def shodan_thread(self):
        pass
    
    def start_scan(self):
        pass
    
    def subdomain_thread(self):
        pass
    
    def update_status(self):
        pass
    
    def whois(self):
        pass
    
    def whois_thread(self):
        pass

if __name__ == "__main__":
    reconx = ReconX()