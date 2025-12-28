import subprocess
import platform
import re

class NetworkScanner:
    def __init__(self, subnet="192.168.1"):
        self.subnet = subnet
        self.active_devices = []

    def ping_ip(self, ip):
        """Ping the IP address to check if it's active"""
        # Validate if the IP is in correct format
        ip_regex = r"^(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$"
        if not re.match(ip_regex, ip):
            print(f"Invalid IP format: {ip}")
            return False
        
        try:
            print(f"Checking {ip}...")
            if platform.system().lower() == "windows":
                result = subprocess.run(['ping', '-n', '1', ip], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            else:
                result = subprocess.run(['ping', '-c', '1', ip], stdout=subprocess.PIPE, stderr=subprocess.PIPE)

            if result.returncode == 0:
                print(f"Device found: {ip}")
                return True
            else:
                print(f"Device not found: {ip}")
                return False
        except Exception as e:
            print(f"Error pinging {ip}: {e}")
            return False

    def scan_network(self):
        """Scan the subnet for active devices"""
        self.active_devices = []
        
        # Validate subnet input
        subnet_parts = self.subnet.split(".")
        if len(subnet_parts) != 3 or not all(part.isdigit() for part in subnet_parts) or not all(0 <= int(part) <= 255 for part in subnet_parts):
            print("Invalid subnet format, ensure it follows the format x.x.x (e.g., 192.168.1).")
            return

        for i in range(1, 255):
            ip = f"{self.subnet}.{i}"  # Full IP address
            if self.ping_ip(ip):
                self.active_devices.append(ip)
        
        if not self.active_devices:
            print("No devices found in the network.")
        else:
            print(f"Active devices found: {self.active_devices}")

    def show_active_devices(self):
        """Display all found active devices"""
        if self.active_devices:
            print("Active Devices:")
            for ip in self.active_devices:
                print(f" - {ip}")
        else:
            print("No active devices to display.")


def main():
    print("Network Firewall Scanner")
    print("==========================")
    print("1. Scan Network for All Active Devices")
    print("2. Allow an IP")
    print("3. Block an IP")
    print("4. Show Allowed IPs")
    print("5. Show Blocked IPs")
    print("6. Exit")

    choice = input("Enter your choice: ")

    if choice == '1':
        subnet = input("Enter the subnet (default 192.168.1): ") or "192.168.1"
        scanner = NetworkScanner(subnet)
        scanner.scan_network()
        scanner.show_active_devices()
    elif choice == '2':
        print("Allow an IP functionality")
    elif choice == '3':
        print("Block an IP functionality")
    elif choice == '4':
        print("Show Allowed IPs functionality")
    elif choice == '5':
        print("Show Blocked IPs functionality")
    elif choice == '6':
        print("Exiting...")
    else:
        print("Invalid choice, please try again.")

if __name__ == "__main__":
    main()
