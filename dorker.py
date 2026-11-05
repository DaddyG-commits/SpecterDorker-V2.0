import sys
import os
import urllib.parse
import time

# Check if a display server is available before loading GUI toolkits
has_display = os.environ.get("DISPLAY") is not None or sys.platform == "win32" or sys.platform == "darwin"

if not has_display and "--gui" not in sys.argv:
    # ---------------------------------------------------------
    # HEADLESS CLI MODE (Optimized for iSH / Alpine Linux Terminal)
    # ---------------------------------------------------------
    DORK_MATRIX = {
        "1": ('🔍 Default Asset Audit', 'intitle:"index of /" OR inurl:/backup OR filetype:sql OR filetype:bak'),
        "2": ('⚡ Exposed Credentials (.env)', 'filetype:env "DB_PASSWORD" OR "JWT_SECRET"'),
        "3": ('Database Log Leaks', 'filetype:log "error lines" OR "pwd=" OR "IDENTIFIED BY"'),
        "4": ('Exposed Config Files', 'filetype:cfg OR filetype:ini "password=" OR "api_key"'),
        "5": ('Open Amazon S3 Buckets', 'site:s3.amazonaws.com "index of /"'),
        "6": ('Public Git Directories', 'inurl:"/.git" "index of /"'),
        "7": ('Vulnerable File Uploads', 'inurl:/wp-content/uploads/ filetype:txt OR filetype:bak'),
        "8": ('Docker / K8s Leaks', 'filetype:yml OR filetype:yaml "docker-compose" OR "kubernetes" password='),
        "9": ('Jenkins Console Outputs', 'inurl:"/job/" filetype:txt "consoleOutput"'),
        "10": ('SSH Key Finder', 'filetype:pem OR filetype:key "BEGIN RSA PRIVATE KEY"'),
        "11": ('Adobe PDF Admin Leaks', 'filetype:pdf "password" OR "admin" site:.edu')
    }

    def run_cli():
        print("\033[1;35m>_ SPECTERDORKER v2.0 // Headless iSH Intelligence Core\033[0m")
        print("\033[0;36mAutomated Open Source Intelligence (OSINT) Dorking Engine\033[0m\n")
        
        target_domain = input("\033[1;33m[?] Enter Target Asset (Domain/IP, or leave blank for Global): \033[0m").strip()
        
        print("\n\033[1;32m[+] Available Dork Payload Classes:\033[0m")
        for key, (name, _) in DORK_MATRIX.items():
            print(f"  [{key}] {name}")
            
        choice = input("\n\033[1;33m[?] Select payload class number [1-11]: \033[0m").strip()
        if choice not in DORK_MATRIX:
            choice = "1"
            print("[-] Invalid selection, defaulting to [1] Default Asset Audit.")
            
        category_name, base_dork = DORK_MATRIX[choice]
        
        print("\n> Initialize Core [OK]")
        print("> Secure Dorking Matrix: LOADED")
        time.sleep(0.5)
        print(f"[*] Activating Intelligence Sweep: {category_name}")
        
        if target_domain:
            if all(c in '0123456789.' for c in target_domain) and target_domain.count('.') == 3:
                final_dork = f'site:"{target_domain}" OR ip:{target_domain} {base_dork}'
                print(f"[+] Direct-to-IP Attack Mode: {target_domain}")
            else:
                final_dork = f"site:{target_domain} {base_dork}"
                print(f"[+] Targeted Domain Sweep: {target_domain}")
        else:
            final_dork = base_dork
            print("[!] Global Sweep Mode (Target Field Empty) - Proceeding...")
            
        print(f"\n[⚙️] Dynamic Query Matrix Compiled:\n    \033[1;36m{final_dork}\033[0m\n")
        
        encoded_dork = urllib.parse.quote_plus(final_dork)
        search_url = f"https://www.google.com/search?q={encoded_dork}"
        
        print("\n\033[1;32m[🚀] INTELLIGENCE SHOT DISPATCHED SUCCESSFULLY.\033[0m")
        print(f"[*] Copy and paste this URL into your browser or curl client:\n")
        print(f"\033[4;34m{search_url}\033[0m\n")

    if __name__ == "__main__":
        run_cli()

else:
    # ---------------------------------------------------------
    # DESKTOP GUI MODE (CustomTkinter)
    # ---------------------------------------------------------
    import tkinter as tk
    import customtkinter as ctk
    import webbrowser
    import threading
    import queue

    ctk.set_appearance_mode("Dark")
    ctk.set_default_color_theme("dark-blue")

    ACE_PURPLE = "#A370F7"

    class SpecterDorker(ctk.CTk):
        def __init__(self):
            super().__init__()
            
            self.title("⚡ SPECTERDORKER v2.0 // The Cyber Intelligence Core")
            self.geometry("950x730")
            self.minsize(800, 650)
            
            self.dork_matrix = {
                "🔍 Default Asset Audit": 'intitle:"index of /" OR inurl:/backup OR filetype:sql OR filetype:bak',
                "⚡ Exposed Credentials (.env)": 'filetype:env "DB_PASSWORD" OR "JWT_SECRET"',
                "Database Log Leaks": 'filetype:log "error lines" OR "pwd=" OR "IDENTIFIED BY"',
                "Exposed Config Files": 'filetype:cfg OR filetype:ini "password=" OR "api_key"',
                "Open Amazon S3 Buckets": 'site:s3.amazonaws.com "index of /"',
                "Public Git Directories": 'inurl:"/.git" "index of /"',
                "Vulnerable File Uploads": 'inurl:/wp-content/uploads/ filetype:txt OR filetype:bak',
                "Docker / K8s Leaks": 'filetype:yml OR filetype:yaml "docker-compose" OR "kubernetes" password=',
                "Jenkins Console Outputs": 'inurl:"/job/" filetype:txt "consoleOutput"',
                "SSH Key Finder": 'filetype:pem OR filetype:key "BEGIN RSA PRIVATE KEY"',
                "Adobe PDF Admin Leaks": 'filetype:pdf "password" OR "admin" site:.edu'
            }
            
            self.log_queue = queue.Queue()
            self.scan_running = False
            
            self.setup_ui()
            self.setup_tags()
            self.animate_title_on_launch()
            self.check_log_queue()
            
        def setup_ui(self):
            self.grid_columnconfigure(0, weight=1)
            self.grid_rowconfigure(2, weight=1)
            
            self.title_label = ctk.CTkLabel(
                self, 
                text=">_ SPECTERDORKER v2.0", 
                font=ctk.CTkFont(family="Courier New", size=26, weight="bold"),
                text_color="#1A1A1A"
            )
            self.title_label.grid(row=0, column=0, pady=(20, 2), sticky="ew")
            
            self.subtitle_label = ctk.CTkLabel(
                self, 
                text="Automated Open Source Intelligence (OSINT) Dorking Engine", 
                font=ctk.CTkFont(family="Courier New", size=13, slant="italic"),
                text_color="gray"
            )
            self.subtitle_label.grid(row=1, column=0, pady=(0, 15), sticky="ew")
            
            self.main_frame = ctk.CTkFrame(self)
            self.main_frame.grid(row=2, column=0, padx=30, pady=(0, 15), sticky="nsew")
            
            self.main_frame.grid_columnconfigure(0, weight=1)
            self.main_frame.grid_rowconfigure(2, weight=1)
            
            self.control_frame = ctk.CTkFrame(self.main_frame, fg_color="transparent")
            self.control_frame.grid(row=0, column=0, padx=20, pady=15, sticky="ew")
            
            self.control_frame.grid_columnconfigure(0, weight=3)
            self.control_frame.grid_columnconfigure(1, weight=4)
            self.control_frame.grid_columnconfigure(2, weight=3)
            
            self.domain_label = ctk.CTkLabel(self.control_frame, text="Target Asset (Domain/IP):", font=ctk.CTkFont(size=13, weight="bold"))
            self.domain_label.grid(row=0, column=0, sticky="w", padx=5, pady=2)
            
            self.domain_entry = ctk.CTkEntry(self.control_frame, placeholder_text="target.com")
            self.domain_entry.grid(row=1, column=0, padx=5, pady=(0, 2), sticky="ew")
            
            self.domain_entry.bind("<Control-v>", self.force_paste)
            self.domain_entry.bind("<Control-V>", self.force_paste)
            self.domain_entry.bind("<Button-2>", self.force_paste)
            self.domain_entry.bind("<Button-3>", self.force_paste)
            
            self.domain_entry.bind("<Enter>", lambda e: self.update_status("Enter the main target to focus your search.", "#AFAFAF"))
            self.domain_entry.bind("<Leave>", lambda e: self.reset_status_bar())

            self.toolbar_frame = ctk.CTkFrame(self.control_frame, fg_color="transparent")
            self.toolbar_frame.grid(row=2, column=0, padx=5, pady=(0, 10), sticky="w")
            
            self.cut_btn = ctk.CTkButton(self.toolbar_frame, text="✂ Cut", width=50, height=20, font=ctk.CTkFont(size=11), fg_color="#222222", hover_color="#333333", command=self.handle_cut)
            self.cut_btn.pack(side="left", padx=(0, 5))
            
            self.copy_btn = ctk.CTkButton(self.toolbar_frame, text="📋 Copy", width=55, height=20, font=ctk.CTkFont(size=11), fg_color="#222222", hover_color="#333333", command=self.handle_copy)
            self.copy_btn.pack(side="left", padx=5)
            
            self.paste_btn = ctk.CTkButton(self.toolbar_frame, text="📥 Paste", width=55, height=20, font=ctk.CTkFont(size=11), fg_color="#222222", hover_color="#333333", command=self.handle_paste)
            self.paste_btn.pack(side="left", padx=5)

            self.category_label = ctk.CTkLabel(self.control_frame, text="Dork Payload Class:", font=ctk.CTkFont(size=13, weight="bold"))
            self.category_label.grid(row=0, column=1, sticky="w", padx=15, pady=2)
            
            self.category_select = ctk.CTkOptionMenu(self.control_frame, values=list(self.dork_matrix.keys()), button_color=ACE_PURPLE, button_hover_color="#8F5EE7")
            self.category_select.grid(row=1, column=1, padx=15, pady=(0, 10), sticky="ew")
            self.category_select.bind("<Enter>", lambda e: self.update_status("Select a category of secrets to scan for.", "#AFAFAF"))
            self.category_select.bind("<Leave>", lambda e: self.reset_status_bar())
            
            self.scan_btn = ctk.CTkButton(
                self.control_frame, 
                text="DEPLOY INTELLIGENCE PING", 
                font=ctk.CTkFont(size=13, weight="bold"),
                command=self.start_scan_thread,
                height=35,
                border_width=2,
                border_color=ACE_PURPLE,
                fg_color="#1A1A1A",
                hover_color=ACE_PURPLE,
                text_color="white"
            )
            self.scan_btn.grid(row=1, column=2, padx=5, pady=(0, 10), sticky="ew")
            
            self.console_label = ctk.CTkLabel(self.main_frame, text="INTERNAL CONSOLE LOG // Live Intelligence Feed", font=ctk.CTkFont(family="Courier New", size=13, weight="bold"), text_color=ACE_PURPLE)
            self.console_label.grid(row=1, column=0, sticky="w", padx=20, pady=(5, 5))

            self.log_output = ctk.CTkTextbox(
                self.main_frame, 
                font=ctk.CTkFont(family="Courier New", size=13),
                fg_color="#101010",
                border_color="#2A2A2A",
                border_width=1,
                text_color="#BBBBBB"
            )
            self.log_output.grid(row=2, column=0, padx=20, pady=(0, 10), sticky="nsew")
            
            self.footer_frame = ctk.CTkFrame(self.main_frame, fg_color="transparent")
            self.footer_frame.grid(row=3, column=0, padx=20, pady=(5, 15), sticky="ew")

            self.status_label = ctk.CTkLabel(self.footer_frame, text="Core Status: Idle", font=ctk.CTkFont(size=12), text_color="gray")
            self.status_label.pack(side="left")

            self.progress_bar = ctk.CTkProgressBar(self.footer_frame, mode="indeterminate", progress_color=ACE_PURPLE, width=150)

        def setup_tags(self):
            self.log_output.tag_config("error", foreground="#FF4C4C")
            self.log_output.tag_config("success", foreground=ACE_PURPLE)

        def update_status(self, text, color="gray"):
            self.status_label.configure(text=text, text_color=color)

        def handle_cut(self):
            try:
                selection = self.domain_entry.get()
                if selection:
                    self.clipboard_clear()
                    self.clipboard_append(selection)
                    self.domain_entry.delete(0, tk.END)
            except tk.TclError:
                pass

        def handle_copy(self):
            try:
                selection = self.domain_entry.get()
                if selection:
                    self.clipboard_clear()
                    self.clipboard_append(selection)
            except tk.TclError:
                pass

        def handle_paste(self):
            try:
                text = self.clipboard_get()
                if text:
                    self.domain_entry.delete(0, tk.END)
                    self.domain_entry.insert(0, text)
            except tk.TclError:
                pass

        def force_paste(self, event):
            self.handle_paste()
            return "break"

        def animate_title_on_launch(self):
            colors = ["#1A1A1A", "#3D2563", "#6136A6", "#8449E2", ACE_PURPLE]
            def run_fade(index=0):
                if index < len(colors):
                    self.title_label.configure(text_color=colors[index])
                    self.after(60, lambda: run_fade(index + 1))
            run_fade()

        def reset_status_bar(self):
            if not self.scan_running:
                self.update_status("Core Status: Idle", "gray")

        def animate_log_message(self, message):
            self.log_queue.put(message)

        def check_log_queue(self):
            try:
                while True:
                    msg = self.log_queue.get_nowait()
                    if msg.startswith("[!] "): 
                        self.log_output.insert("end", msg + "\n", "error")
                    elif msg.startswith("[🚀] ") or msg.startswith("[+✔] "): 
                        self.log_output.insert("end", msg + "\n", "success")
                    elif msg.startswith("[STATUS] "): 
                        self.update_status(msg.replace("[STATUS] ", "").strip(), ACE_PURPLE)
                    elif msg == "__CLEAR_LOGS__":
                        self.log_output.delete("1.0", "end")
                        self.log_output.configure(text_color="white")
                    elif msg == "__RESET_TEXT_COLOR__":
                        self.log_output.configure(text_color="#BBBBBB")
                    else:
                        self.log_output.insert("end", msg + "\n")
                    self.log_output.see("end")
            except queue.Empty:
                pass
            self.after(50, self.check_log_queue)

        def start_scan_thread(self):
            if self.scan_running:
                return
            
            target_domain = self.domain_entry.get().strip()
            selected_category = self.category_select.get()
            
            threading.Thread(
                target=self.execute_core_scan, 
                args=(target_domain, selected_category), 
                daemon=True
            ).start()

        def execute_core_scan(self, target_domain, selected_category):
            self.scan_running = True
            
            self.scan_btn.configure(state="disabled", text="[PINGING NET]...")
            self.progress_bar.pack(side="right")
            self.progress_bar.start()
            
            self.log_queue.put("__CLEAR_LOGS__")
            
            self.animate_log_message("> Initialize Core [OK]")
            self.animate_log_message("> Secure Dorking Matrix: LOADED")
            self.log_queue.put("[STATUS] Compiling Payload...")
            time.sleep(1.2)
            
            base_dork = self.dork_matrix[selected_category]
            self.animate_log_message(f"\n[*] Activating Intelligence Sweep: {selected_category}")
            time.sleep(0.5)

            if target_domain:
                if all(c in '0123456789.' for c in target_domain) and target_domain.count('.') == 3:
                    final_dork = f'site:"{target_domain}" OR ip:{target_domain} {base_dork}'
                    self.animate_log_message(f"[+] Direct-to-IP Attack Mode: {target_domain}")
                else:
                    final_dork = f"site:{target_domain} {base_dork}"
                    self.animate_log_message(f"[+] Targeted Domain Sweep: {target_domain}")
            else:
                final_dork = base_dork
                self.animate_log_message("[!] Global Sweep Mode (Target Field Empty) - Proceeding...")
                time.sleep(1.0)
                
            self.animate_log_message(f"[⚙️] Dynamic Query Matrix Compiled:\n    {final_dork}\n")
            self.log_queue.put("[STATUS] Preparing to open in default browser...")
            time.sleep(1.0)
            
            self.animate_log_message("[...] Formatting URL parameters...")
            encoded_dork = urllib.parse.quote_plus(final_dork)
            search_url = f"https://www.google.com/search?q={encoded_dork}"
            time.sleep(0.5)
            
            self.animate_log_message("[...] Handing off query to browser...")
            time.sleep(0.8)

            webbrowser.open(search_url)
            
            self.animate_log_message("\n[🚀] INTELLIGENCE SHOT DISPATCHED SUCCESSFULLY.")
            self.animate_log_message("[+✔] Query payload launched into default system browser.")
            self.animate_log_message("[$] Audit results visible in browser window.")
            
            time.sleep(1.0)
            
            self.progress_bar.stop()
            self.progress_bar.pack_forget()
            self.log_queue.put("__RESET_TEXT_COLOR__")
            self.scan_running = False
            self.reset_status_bar()
            self.scan_btn.configure(state="normal", text="DEPLOY INTELLIGENCE PING")

    if __name__ == "__main__":
        app = SpecterDorker()
        app.mainloop()
