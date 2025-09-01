import threading
import time
import logging
from core.usb_watcher import USBWatcher
from core.file_manager import FileManager
from scan.scanner import FileScanner
from core.utils import setup_logging, human_readable_size, show_logs, clear_logs
from config import show_config

logger = logging.getLogger('vaultusb.console')

class VaultUSBConsole:
    def __init__(self):
        self.file_manager = FileManager()
        self.scanner = FileScanner(self.file_manager)
        self.watcher = USBWatcher(self.scanner.scan_device)
        self.running = False
        
    def start_monitoring(self):
        """Start the USB monitoring service"""
        if self.running:
            print("Service is already running")
            return
            
        self.running = True
        self.watcher.start()
        
        print("VaultUSB Service Started")
        print("Monitoring for USB devices...")
        print("Type 'help' for available commands")
        
        # Start console input thread
        input_thread = threading.Thread(target=self._handle_input)
        input_thread.daemon = True
        input_thread.start()
        
        # Keep main thread alive
        try:
            while self.running:
                time.sleep(0.1)
        except KeyboardInterrupt:
            self.stop()
            
    def stop(self):
        """Stop the VaultUSB service"""
        self.running = False
        self.watcher.stop()
        print("VaultUSB Service Stopped")
        
    def _handle_input(self):
        """Handle console input"""
        while self.running:
            try:
                user_input = input().strip().lower()
                if user_input == 'q':
                    self.stop()
                    break
                elif user_input == 's':
                    self._show_status()
                elif user_input == 'c':
                    self._cleanup_quarantine()
                elif user_input == 'listq':
                    self._list_quarantine()
                elif user_input == 'log':
                    show_logs()
                elif user_input == 'cl':
                    clear_logs()
                elif user_input == 'config':
                    show_config()
                elif user_input == 'help':
                    self._show_help()
                else:
                    print("Unknown command. Type 'help' for available commands")
            except EOFError:
                break
            except Exception as e:
                logger.error(f"Error handling input: {e}")
                
    def _show_status(self):
        """Show current status"""
        stats = self.scanner.get_stats()
        quarantine_stats = self.file_manager.get_quarantine_stats()
        safe_stats = self.file_manager.get_safe_stats()
        
        print("\n" + "="*50)
        print("VAULTUSB STATUS")
        print("="*50)
        print(f"Monitoring: {'ACTIVE' if self.running else 'INACTIVE'}")
        print(f"Connected devices: {len(self.watcher.get_current_devices())}")
        print(f"Total files scanned: {stats['total_scanned']}")
        print(f"Clean files: {stats['clean_files']}")
        print(f"Quarantined files: {stats['quarantined_files']}")
        print(f"  - Heuristic detections: {stats['heuristic_detections']}")
        print(f"  - Signature detections: {stats['signature_detections']}")
        print(f"  - ClamAV detections: {stats['clamav_detections']}")
        print(f"Quarantine: {quarantine_stats['total_files']} files "
              f"({human_readable_size(quarantine_stats['total_size'])})")
        print(f"Safe files: {safe_stats['total_files']} files "
              f"({human_readable_size(safe_stats['total_size'])})")
        print("="*50)
        
    def _cleanup_quarantine(self):
        """Clean up old quarantined files"""
        removed = self.file_manager.cleanup_quarantine()
        print(f"Removed {removed} old files from quarantine")
        
    def _list_quarantine(self):
        """List quarantined files"""
        quarantine_list = self.file_manager.list_quarantine()
        if not quarantine_list:
            print("No files in quarantine")
            return
            
        print("\n" + "="*60)
        print("QUARANTINED FILES")
        print("="*60)
        for i, file_info in enumerate(quarantine_list, 1):
            print(f"{i}. {file_info['filename']}")
            print(f"   Reason: {file_info['reason']}")
            print(f"   Date: {file_info['timestamp']}")
            print(f"   Size: {human_readable_size(file_info['size'])}")
            print(f"   Original: {file_info['original_path']}")
            print()
            
    def _show_help(self):
        """Show available commands"""
        print("\n" + "="*50)
        print("VAULTUSB COMMANDS")
        print("="*50)
        print("q          - Quit monitoring")
        print("s          - Show status")
        print("c          - Cleanup old quarantined files")
        print("listq      - List all quarantined files")
        print("log        - Show recent logs")
        print("cl         - Clear log file")
        print("config     - Show current configuration")
        print("help       - Show this help message")
        print("="*50)
        
    def scan_directory(self, directory_path, device_id="manual_scan"):
        """Manually scan a directory"""
        print(f"Scanning directory: {directory_path}")
        self.scanner.scan_device(directory_path, device_id)
        print("Directory scan completed")

def show_menu():
    """Display the main menu"""
    print("\n" + "="*50)
    print("            VAULTUSB - USB SECURITY SYSTEM")
    print("="*50)
    print("1. Start USB Monitoring Service")
    print("2. Scan a specific directory")
    print("3. Show status")
    print("4. Cleanup quarantine (remove old files)")
    print("5. Help")
    print("6. Exit")
    print("="*50)
    
    choice = input("Enter your choice (1-6): ").strip()
    return choice

def main():
    """Main console interface"""
    # Setup logging
    setup_logging()
    logger.info("VaultUSB started")
    
    console = VaultUSBConsole()
    
    while True:
        choice = show_menu()
        
        if choice == '1':
            console.start_monitoring()
        elif choice == '2':
            path = input("Enter directory path to scan: ").strip()
            if path:
                console.scan_directory(path)
            else:
                print("No path provided")
        elif choice == '3':
            console._show_status()
        elif choice == '4':
            console._cleanup_quarantine()
        elif choice == '5':
            console._show_help()
        elif choice == '6':
            console.stop()
            print("Goodbye!")
            break
        else:
            print("Invalid choice. Please try again.")

if __name__ == "__main__":
    main()