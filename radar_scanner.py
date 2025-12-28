#!/usr/bin/env python3
"""
Network Firewall Scanner with Radar GUI and Active IP Blocking
Requires: root/admin privileges, iptables (Linux) or Windows Firewall, tkinter
"""

import subprocess
import json
import time
import platform
import os
import math
import threading
from datetime import datetime
from typing import List, Dict, Set
import tkinter as tk
from tkinter import ttk, messagebox

# On Windows use winsound to generate short tones (no external dependencies)
try:
    import winsound
except Exception:
    winsound = None

# Optional in-app MP3 playback via python-vlc (keeps file unchanged)
try:
    import vlc
except Exception:
    vlc = None

# Optional in-app playback via pygame (preferred if available)
try:
    import pygame
except Exception:
    pygame = None

class NetworkFirewall:
    def __init__(self, config_file="firewall_config.json"):
        self.config_file = config_file
        self.allowed_ips: Set[str] = set()
        self.blocked_ips: Set[str] = set()
        self.os_type = platform.system()
        self.log_file = "firewall_log.txt"
        self.devices = []
        self.blocked_attempts = 0
        
        # Load configuration
        self.load_config()
        
        # Initialize firewall rules
        self.initialize_firewall()
    
    def load_config(self):
        """Load allowed IPs from config file"""
        try:
            if os.path.exists(self.config_file):
                with open(self.config_file, 'r') as f:
                    config = json.load(f)
                    self.allowed_ips = set(config.get('allowed_ips', []))
            else:
                # Default allowed IPs
                self.allowed_ips = {
                    '192.168.1.100',
                    '192.168.1.101',
                    '10.0.0.50',
                    '127.0.0.1',  # localhost
                }
                self.save_config()
        except Exception as e:
            self.log(f"Error loading config: {e}")
            self.allowed_ips = {'127.0.0.1'}
    
    def save_config(self):
        """Save current configuration to file"""
        try:
            config = {
                'allowed_ips': list(self.allowed_ips),
                'last_updated': datetime.now().isoformat()
            }
            with open(self.config_file, 'w') as f:
                json.dump(config, f, indent=2)
        except Exception as e:
            self.log(f"Error saving config: {e}")
    
    def log(self, message: str):
        """Log events to file and console"""
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        log_entry = f"[{timestamp}] {message}"
        print(log_entry)
        
        try:
            with open(self.log_file, 'a', encoding='utf-8') as f:
                f.write(log_entry + '\n')
        except Exception as e:
            print(f"Error writing to log: {e}")
    
    def check_root_privileges(self):
        """Check if running with admin/root privileges"""
        if self.os_type == "Windows":
            try:
                import ctypes
                return ctypes.windll.shell32.IsUserAnAdmin()
            except:
                return False
        else:  # Linux/Unix
            return os.geteuid() == 0
    
    def initialize_firewall(self):
        """Initialize firewall with default policies"""
        if not self.check_root_privileges():
            self.log("WARNING: Not running with admin/root privileges!")
            self.log("Firewall rules will NOT be applied.")
            return
        
        self.log("Initializing firewall...")
        
        if self.os_type == "Linux":
            self._init_linux_firewall()
        elif self.os_type == "Windows":
            self._init_windows_firewall()
    
    def _init_linux_firewall(self):
        """Initialize iptables rules on Linux"""
        try:
            subprocess.run(['iptables', '-P', 'INPUT', 'DROP'], check=True)
            subprocess.run(['iptables', '-P', 'FORWARD', 'DROP'], check=True)
            subprocess.run(['iptables', '-A', 'INPUT', '-i', 'lo', '-j', 'ACCEPT'], check=True)
            subprocess.run(['iptables', '-A', 'INPUT', '-m', 'state', '--state', 'ESTABLISHED,RELATED', '-j', 'ACCEPT'], check=True)
            self.log("Linux firewall initialized with iptables")
        except Exception as e:
            self.log(f"Error initializing iptables: {e}")
    
    def _init_windows_firewall(self):
        """Initialize Windows Firewall rules"""
        try:
            subprocess.run(['netsh', 'advfirewall', 'set', 'allprofiles', 'state', 'on'], 
                         check=True, capture_output=True)
            subprocess.run(['netsh', 'advfirewall', 'set', 'allprofiles', 'firewallpolicy', 'blockinbound,allowoutbound'], 
                         check=True, capture_output=True)
            self.log("Windows Firewall initialized")
        except Exception as e:
            self.log(f"Error initializing Windows Firewall: {e}")
    
    def allow_ip(self, ip_address: str):
        """Add IP to allowed list and create firewall rule"""
        if ip_address in self.allowed_ips:
            return
        
        self.allowed_ips.add(ip_address)
        self.save_config()
        
        if not self.check_root_privileges():
            self.log(f"IP {ip_address} added to allowed list (rule not applied - no admin privileges)")
            return
        
        if self.os_type == "Linux":
            try:
                subprocess.run(['iptables', '-A', 'INPUT', '-s', ip_address, '-j', 'ACCEPT'], check=True)
                self.log(f"✓ ALLOWED: {ip_address}")
            except Exception as e:
                self.log(f"Error allowing IP {ip_address}: {e}")
        elif self.os_type == "Windows":
            try:
                rule_name = f"Allow_{ip_address.replace('.', '_')}"
                subprocess.run([
                    'netsh', 'advfirewall', 'firewall', 'add', 'rule',
                    f'name={rule_name}', 'dir=in', 'action=allow',
                    f'remoteip={ip_address}'
                ], check=True, capture_output=True)
                self.log(f"✓ ALLOWED: {ip_address}")
            except Exception as e:
                self.log(f"Error allowing IP {ip_address}: {e}")
    
    def block_ip(self, ip_address: str):
        """Remove IP from allowed list and block it"""
        if ip_address in self.allowed_ips:
            self.allowed_ips.remove(ip_address)
            self.save_config()
        
        self.blocked_ips.add(ip_address)
        self.blocked_attempts += 1
        
        if not self.check_root_privileges():
            self.log(f"IP {ip_address} blocked (rule not applied - no admin privileges)")
            return
        
        if self.os_type == "Linux":
            try:
                subprocess.run(['iptables', '-D', 'INPUT', '-s', ip_address, '-j', 'ACCEPT'], 
                             stderr=subprocess.DEVNULL)
                subprocess.run(['iptables', '-A', 'INPUT', '-s', ip_address, '-j', 'DROP'], check=True)
                self.log(f"✗ BLOCKED: {ip_address}")
            except Exception as e:
                self.log(f"Error blocking IP {ip_address}: {e}")
        elif self.os_type == "Windows":
            try:
                rule_name = f"Block_{ip_address.replace('.', '_')}"
                subprocess.run([
                    'netsh', 'advfirewall', 'firewall', 'delete', 'rule',
                    f'name=Allow_{ip_address.replace(".", "_")}'
                ], stderr=subprocess.DEVNULL, capture_output=True)
                subprocess.run([
                    'netsh', 'advfirewall', 'firewall', 'add', 'rule',
                    f'name={rule_name}', 'dir=in', 'action=block',
                    f'remoteip={ip_address}'
                ], check=True, capture_output=True)
                self.log(f"✗ BLOCKED: {ip_address}")
            except Exception as e:
                self.log(f"Error blocking IP {ip_address}: {e}")
    
    def scan_network(self):
        """Scan for active devices on network"""
        devices = []
        try:
            result = subprocess.run(['arp', '-a'], capture_output=True, text=True)
            lines = result.stdout.split('\n')
            
            for line in lines:
                if self.os_type == "Linux":
                    if '(' in line and ')' in line:
                        ip = line.split('(')[1].split(')')[0]
                        if ip and ip != '127.0.0.1':
                            devices.append(ip)
                else:  # Windows
                    parts = line.split()
                    if len(parts) >= 2 and parts[0].count('.') == 3:
                        devices.append(parts[0])
        except Exception as e:
            self.log(f"Error scanning: {e}")
        
        return devices


class RadarGUI:
    def __init__(self, firewall: NetworkFirewall):
        self.firewall = firewall
        self.root = tk.Tk()
        self.root.title("🛡️ Network Firewall Radar Scanner")
        self.root.geometry("1200x800")
        self.root.configure(bg='#0a0e27')
        
        # Radar parameters
        self.sweep_angle = 0
        self.device_angles = {}
        self.running = True
        # Sweep speed controls
        self.sweep_step = 6    # degrees per frame (increase to speed up)
        self.sweep_sleep = 0.02  # seconds per frame (decrease to speed up)
        # Audio (winsound fallback)
        self.audio_enabled = False
        self.audio_mode = None
        self.last_beep_time = 0.0
        self.beep_interval = 0.05  # seconds, minimum time between generated beeps
        if platform.system() == "Windows" and winsound is not None:
            self.audio_enabled = True
            self.audio_mode = 'winsound'
        
        # Generate initial device positions
        self._generate_device_positions()
        
        # Setup GUI
        self._setup_gui()

        # No external audio dependency required; using generated tones if available
        # Prefer in-app MP3 playback via python-vlc to preserve original sound
        self.in_app_mp3 = False
        self.vlc_instance = None
        self.vlc_player = None
        self.MP3_FILE = "sonar_sound_effect_mp3_60106.mp3"
        # prefer pygame if available — attempt to initialize mixer here (main thread)
        self.pygame_available = False
        if pygame is not None:
            try:
                try:
                    pygame.mixer.init()
                except Exception:
                    # try a basic init fallback
                    pygame.mixer.init(frequency=22050)
                self.pygame_available = True
            except Exception as e:
                self.firewall.log(f"pygame mixer init failed: {e}")
                self.pygame_available = False

        if not self.pygame_available and vlc is not None:
            try:
                self.vlc_instance = vlc.Instance()
                self.in_app_mp3 = True
            except Exception:
                self.in_app_mp3 = False
        
        # Start animations
        self._start_radar_sweep()
        self._start_network_scan()

        # Start MP3 playback: prefer pygame if available, otherwise try VLC, otherwise system player
        if self.pygame_available:
            threading.Thread(target=self._start_pygame_playback, daemon=True).start()
        elif self.in_app_mp3:
            threading.Thread(target=self._start_vlc_playback, daemon=True).start()
        else:
            threading.Thread(target=self._launch_system_player, daemon=True).start()
    
    def _generate_device_positions(self):
        """Generate random angles and distances for devices"""
        import random
        
        # Simulated devices
        all_ips = list(self.firewall.allowed_ips) + ['192.168.1.250', '172.16.0.99', '10.0.0.123']
        
        for ip in all_ips:
            self.device_angles[ip] = {
                'angle': random.uniform(0, 360),
                'distance': random.uniform(0.4, 0.9),
                'orbit_speed': random.uniform(0.1, 0.3)
            }
    
    def _setup_gui(self):
        """Setup the GUI layout"""
        # Title
        title_frame = tk.Frame(self.root, bg='#0a0e27')
        title_frame.pack(pady=10)
        
        title = tk.Label(title_frame, text="NETWORK FIREWALL RADAR", 
                        font=('Courier', 24, 'bold'), fg='#00ff41', bg='#0a0e27')
        title.pack()
        
        subtitle = tk.Label(title_frame, 
                          text=f"OS: {self.firewall.os_type} | Admin: {'YES' if self.firewall.check_root_privileges() else 'NO'}", 
                          font=('Courier', 10), fg='#888888', bg='#0a0e27')
        subtitle.pack()
        
        # Main container
        main_frame = tk.Frame(self.root, bg='#0a0e27')
        main_frame.pack(fill=tk.BOTH, expand=True, padx=20, pady=10)
        
        # Left side - Radar display
        radar_frame = tk.Frame(main_frame, bg='#0a0e27')
        radar_frame.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        
        self.canvas = tk.Canvas(radar_frame, width=600, height=600, 
                               bg='#000000', highlightthickness=0)
        self.canvas.pack(pady=10)
        
        # Legend
        legend_frame = tk.Frame(radar_frame, bg='#0a0e27')
        legend_frame.pack()
        
        tk.Label(legend_frame, text="● AUTHORIZED", font=('Courier', 12, 'bold'),
                fg='#00ff41', bg='#0a0e27').pack(side=tk.LEFT, padx=20)
        tk.Label(legend_frame, text="● UNAUTHORIZED", font=('Courier', 12, 'bold'),
                fg='#ff0000', bg='#0a0e27').pack(side=tk.LEFT, padx=20)
        
        # Right side - Control panel
        control_frame = tk.Frame(main_frame, bg='#1a1e3a', relief=tk.RAISED, borderwidth=2)
        control_frame.pack(side=tk.RIGHT, fill=tk.BOTH, padx=(20, 0))
        
        # Stats
        stats_frame = tk.LabelFrame(control_frame, text="SECURITY STATS", 
                                   font=('Courier', 12, 'bold'), fg='#00ff41', 
                                   bg='#1a1e3a', relief=tk.GROOVE, borderwidth=2)
        stats_frame.pack(pady=10, padx=10, fill=tk.X)
        
        self.stats_labels = {}
        stats = [
            ('Total Devices:', 'total'),
            ('Authorized:', 'authorized'),
            ('Blocked:', 'blocked'),
            ('Threats Detected:', 'threats')
        ]
        
        for label_text, key in stats:
            frame = tk.Frame(stats_frame, bg='#1a1e3a')
            frame.pack(fill=tk.X, pady=5, padx=10)
            tk.Label(frame, text=label_text, font=('Courier', 10),
                    fg='#888888', bg='#1a1e3a').pack(side=tk.LEFT)
            self.stats_labels[key] = tk.Label(frame, text="0", font=('Courier', 10, 'bold'),
                                             fg='#00ff41', bg='#1a1e3a')
            self.stats_labels[key].pack(side=tk.RIGHT)
        
        # Add IP
        add_frame = tk.LabelFrame(control_frame, text="ADD AUTHORIZED IP", 
                                 font=('Courier', 12, 'bold'), fg='#00ff41',
                                 bg='#1a1e3a', relief=tk.GROOVE, borderwidth=2)
        add_frame.pack(pady=10, padx=10, fill=tk.X)
        
        self.ip_entry = tk.Entry(add_frame, font=('Courier', 11), bg='#0a0e27',
                                fg='#00ff41', insertbackground='#00ff41')
        self.ip_entry.pack(pady=10, padx=10, fill=tk.X)
        self.ip_entry.insert(0, "192.168.1.100")
        
        tk.Button(add_frame, text="AUTHORIZE IP", command=self._add_ip,
                 font=('Courier', 10, 'bold'), bg='#00ff41', fg='#000000',
                 activebackground='#00cc33').pack(pady=5, padx=10)
        
        # Device list
        list_frame = tk.LabelFrame(control_frame, text="DETECTED DEVICES",
                                  font=('Courier', 12, 'bold'), fg='#00ff41',
                                  bg='#1a1e3a', relief=tk.GROOVE, borderwidth=2)
        list_frame.pack(pady=10, padx=10, fill=tk.BOTH, expand=True)
        
        # Scrollable device list
        scroll = tk.Scrollbar(list_frame)
        scroll.pack(side=tk.RIGHT, fill=tk.Y)
        
        self.device_listbox = tk.Listbox(list_frame, font=('Courier', 9),
                                        bg='#0a0e27', fg='#00ff41',
                                        selectbackground='#00ff41',
                                        selectforeground='#000000',
                                        yscrollcommand=scroll.set)
        self.device_listbox.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)
        scroll.config(command=self.device_listbox.yview)
        
        # Block button
        tk.Button(list_frame, text="BLOCK SELECTED", command=self._block_selected,
                 font=('Courier', 10, 'bold'), bg='#ff0000', fg='#ffffff',
                 activebackground='#cc0000').pack(pady=5, padx=10)
        
        # Log area
        log_frame = tk.LabelFrame(control_frame, text="ACTIVITY LOG",
                                 font=('Courier', 12, 'bold'), fg='#00ff41',
                                 bg='#1a1e3a', relief=tk.GROOVE, borderwidth=2)
        log_frame.pack(pady=10, padx=10, fill=tk.BOTH, expand=True)
        
        scroll_log = tk.Scrollbar(log_frame)
        scroll_log.pack(side=tk.RIGHT, fill=tk.Y)
        
        self.log_text = tk.Text(log_frame, font=('Courier', 8), height=8,
                               bg='#0a0e27', fg='#888888',
                               yscrollcommand=scroll_log.set)
        self.log_text.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)
        scroll_log.config(command=self.log_text.yview)

    def _init_audio(self):
        pass
    
    def _draw_radar(self):
        """Draw the radar display"""
        self.canvas.delete('all')
        
        center_x, center_y = 300, 300
        radius = 250
        
        # Draw concentric circles
        for i in range(1, 5):
            r = radius * i / 4
            self.canvas.create_oval(center_x - r, center_y - r,
                                   center_x + r, center_y + r,
                                   outline='#1a3a1a', width=1)
        
        # Draw cross lines
        self.canvas.create_line(center_x - radius, center_y,
                               center_x + radius, center_y,
                               fill='#1a3a1a', width=1)
        self.canvas.create_line(center_x, center_y - radius,
                               center_x, center_y + radius,
                               fill='#1a3a1a', width=1)
        
        # Draw sweep line
        end_x = center_x + radius * math.cos(math.radians(self.sweep_angle))
        end_y = center_y + radius * math.sin(math.radians(self.sweep_angle))
        self.canvas.create_line(center_x, center_y, end_x, end_y,
                               fill='#00ff41', width=2)
        
        # Draw sweep arc (fade effect)
        for i in range(30):
            angle = self.sweep_angle - i
            alpha = 1 - (i / 30)
            color_val = int(255 * alpha)
            color = f'#{0:02x}{color_val:02x}{int(color_val*0.25):02x}'
            
            x = center_x + (radius - 5) * math.cos(math.radians(angle))
            y = center_y + (radius - 5) * math.sin(math.radians(angle))
            
            self.canvas.create_oval(x - 2, y - 2, x + 2, y + 2,
                                   fill=color, outline='')
        
        # Draw devices
        all_ips = list(self.device_angles.keys())
        
        for ip in all_ips:
            pos = self.device_angles[ip]
            
            # Update orbit angle
            pos['angle'] = (pos['angle'] + pos['orbit_speed']) % 360
            
            # Calculate position
            angle_rad = math.radians(pos['angle'])
            x = center_x + radius * pos['distance'] * math.cos(angle_rad)
            y = center_y + radius * pos['distance'] * math.sin(angle_rad)
            
            # Determine color
            is_allowed = ip in self.firewall.allowed_ips
            color = '#00ff41' if is_allowed else '#ff0000'
            
            # Draw device dot
            self.canvas.create_oval(x - 6, y - 6, x + 6, y + 6,
                                   fill=color, outline='')
            
            # Draw pulse ring
            self.canvas.create_oval(x - 12, y - 12, x + 12, y + 12,
                                   outline=color, width=1)
            
            # Draw IP label
            self.canvas.create_text(x, y - 20, text=ip,
                                   fill=color, font=('Courier', 7, 'bold'))
    
    def _start_radar_sweep(self):
        """Animate radar sweep"""
        def sweep():
            while self.running:
                self.sweep_angle = (self.sweep_angle + self.sweep_step) % 360
                self._draw_radar()
                # Generate a short tone synchronized with sweep (Windows winsound fallback)
                if self.audio_enabled and self.audio_mode == 'winsound':
                    # Throttle beeps to avoid flooding
                    now = time.time()
                    if now - self.last_beep_time >= self.beep_interval:
                        self.last_beep_time = now
                        angle = self.sweep_angle
                        # Map angle to frequency (left lower, right higher)
                        rad = math.radians(angle)
                        pan_val = math.cos(rad)  # -1..1
                        freq = int(600 + int((pan_val + 1) / 2 * 1000))
                        dur = 40  # milliseconds
                        try:
                            threading.Thread(target=self._play_beep_for_angle, args=(freq, dur), daemon=True).start()
                        except Exception:
                            self.audio_enabled = False
                time.sleep(self.sweep_sleep)
        
        thread = threading.Thread(target=sweep, daemon=True)
        thread.start()
    
    def _start_network_scan(self):
        """Periodic network scanning"""
        def scan():
            while self.running:
                self._update_device_list()
                self._update_stats()
                time.sleep(5)
        
        thread = threading.Thread(target=scan, daemon=True)
        thread.start()
    
    def _update_device_list(self):
        """Update the device listbox"""
        self.device_listbox.delete(0, tk.END)
        
        for ip in sorted(self.device_angles.keys()):
            is_allowed = ip in self.firewall.allowed_ips
            status = "✓ AUTH" if is_allowed else "✗ BLOCK"
            color = 'green' if is_allowed else 'red'
            
            self.device_listbox.insert(tk.END, f"{status} | {ip}")
            self.device_listbox.itemconfig(tk.END, fg=color if is_allowed else 'red')
    
    def _update_stats(self):
        """Update statistics"""
        total = len(self.device_angles)
        authorized = len([ip for ip in self.device_angles if ip in self.firewall.allowed_ips])
        blocked = total - authorized
        
        self.stats_labels['total'].config(text=str(total))
        self.stats_labels['authorized'].config(text=str(authorized), fg='#00ff41')
        self.stats_labels['blocked'].config(text=str(blocked), fg='#ff0000')
        self.stats_labels['threats'].config(text=str(self.firewall.blocked_attempts), fg='#ff0000')

    def _play_beep_for_angle(self, freq: int, duration_ms: int):
        """Play a short beep (Windows winsound). Runs in a background thread."""
        try:
            if winsound is not None:
                winsound.Beep(freq, duration_ms)
        except Exception:
            # Ignore audio errors — disable future attempts
            self.audio_enabled = False

    def _launch_system_player(self):
        """Open the MP3 with the system default player (non-blocking)."""
        try:
            path = os.path.abspath(self.MP3_FILE)
            if not os.path.exists(path):
                self.firewall.log(f"MP3 not found: {path}")
                return

            system = platform.system()
            if system == 'Windows':
                try:
                    os.startfile(path)
                except Exception as e:
                    # fallback to subprocess
                    subprocess.Popen(['cmd', '/c', 'start', '""', path], shell=True)
            elif system == 'Darwin':
                subprocess.Popen(['open', path])
            else:
                subprocess.Popen(['xdg-open', path])

            self.firewall.log(f"Opened MP3 with system player: {path}")
        except Exception as e:
            self.firewall.log(f"Failed to open MP3: {e}")

    def _start_vlc_playback(self):
        """Start playback using python-vlc in the background, loop indefinitely without modifying the file."""
        try:
            path = os.path.abspath(self.MP3_FILE)
            if not os.path.exists(path):
                self.firewall.log(f"MP3 not found for VLC: {path}")
                return

            media = self.vlc_instance.media_new(path, 'input-repeat=-1')
            player = self.vlc_instance.media_player_new()
            player.set_media(media)
            # Start playback
            player.play()
            self.vlc_player = player
            # Disable generated beeps to avoid changing the original sound
            self.audio_enabled = False
            self.firewall.log(f"Playing MP3 in-app via VLC: {path}")
        except Exception as e:
            self.firewall.log(f"VLC playback failed: {e}")

    def _start_pygame_playback(self):
        """Start playback using pygame mixer in the background, loop indefinitely without modifying the file."""
        try:
            path = os.path.abspath(self.MP3_FILE)
            if not os.path.exists(path):
                self.firewall.log(f"MP3 not found for pygame: {path}")
                return

            # Initialize mixer if not already initialized
            try:
                if not pygame.mixer.get_init():
                    pygame.mixer.init()
            except Exception:
                # Try a basic init
                pygame.mixer.init(frequency=22050)

            # Load and play looped
            try:
                pygame.mixer.music.load(path)
                pygame.mixer.music.play(loops=-1)
                # Disable generated beeps to preserve original sound
                self.audio_enabled = False
                self.firewall.log(f"Playing MP3 in-app via pygame: {path}")
            except Exception as e:
                self.firewall.log(f"pygame playback load/play failed: {e}")
        except Exception as e:
            self.firewall.log(f"pygame playback failed: {e}")
    
    def _add_ip(self):
        """Add IP to authorized list"""
        ip = self.ip_entry.get().strip()
        if ip:
            self.firewall.allow_ip(ip)
            
            if ip not in self.device_angles:
                import random
                self.device_angles[ip] = {
                    'angle': random.uniform(0, 360),
                    'distance': random.uniform(0.4, 0.9),
                    'orbit_speed': random.uniform(0.1, 0.3)
                }
            
            self._log(f"✓ AUTHORIZED: {ip}")
            self.ip_entry.delete(0, tk.END)
    
    def _block_selected(self):
        """Block selected device"""
        selection = self.device_listbox.curselection()
        if selection:
            item = self.device_listbox.get(selection[0])
            ip = item.split('|')[1].strip()
            self.firewall.block_ip(ip)
            self._log(f"✗ BLOCKED: {ip}")
    
    def _log(self, message):
        """Add message to log"""
        timestamp = datetime.now().strftime("%H:%M:%S")
        self.log_text.insert(tk.END, f"[{timestamp}] {message}\n")
        self.log_text.see(tk.END)
    
    def run(self):
        """Start the GUI"""
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)
        self.root.mainloop()
    
    def _on_close(self):
        """Clean shutdown"""
        self.running = False
        self.root.destroy()


def main():
    print("🛡️  Network Firewall Radar Scanner")
    print("=" * 60)
    
    # Initialize firewall
    firewall = NetworkFirewall()
    
    # Apply initial rules
    for ip in firewall.allowed_ips:
        firewall.allow_ip(ip)
    
    # Launch GUI
    gui = RadarGUI(firewall)
    gui.run()


if __name__ == "__main__":
    main()