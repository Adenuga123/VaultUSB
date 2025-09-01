import os
from pathlib import Path

# ==============================
# Base paths
# ==============================
BASE_DIR = Path(__file__).parent
LOG_DIR = BASE_DIR / "logs"
QUARANTINE_DIR = BASE_DIR / "quarantine"
SAFE_DIR = Path.home() / "VaultUSB_Safe"

# Create directories if they don't exist
LOG_DIR.mkdir(exist_ok=True)
QUARANTINE_DIR.mkdir(exist_ok=True)
SAFE_DIR.mkdir(exist_ok=True)

# ==============================
# Logging configuration
# ==============================
LOG_FILE = LOG_DIR / "vaultusb.log"
LOG_LEVEL = "INFO"  # DEBUG, INFO, WARNING, ERROR, CRITICAL
MAX_LOG_SIZE = 5 * 1024 * 1024  # 5 MB per log file
BACKUP_LOG_COUNT = 3            # keep last 3 rotated logs
ALLOW_LOG_CLEAR = True          # toggle if you want clear-log feature

# ==============================
# Scanning configuration
# ==============================
MAX_FILE_SIZE = 100 * 1024 * 1024  # 100MB max file size to scan
SCAN_TIMEOUT = 30  # seconds per scan operation

# ==============================
# ClamAV configuration
# ==============================
CLAMAV_ENABLED = True
CLAMAV_SOCKET = "/var/run/clamav/clamd.ctl"  # Default ClamAV socket
CLAMAV_FALLBACK = True

# ==============================
# Heuristic rules
# ==============================
SUSPICIOUS_EXTENSIONS = ['.exe', '.bat', '.cmd', '.scr', '.vbs', '.ps1', '.js', '.jar']
SUSPICIOUS_KEYWORDS = ['autoexec', 'autorun', 'install', 'setup', 'keygen', 'crack']
SUSPICIOUS_PATTERNS = [
    rb'MZ',     # Executable header
    rb'%PDF',   # PDF header (can be exploited)
]

# ==============================
# Quarantine settings
# ==============================
QUARANTINE_MAX_DAYS = 30  # Auto-delete files after this period

def show_config():
    """Display current configuration settings"""
    print("\n" + "="*60)
    print("VAULTUSB CONFIGURATION")
    print("="*60)
    
    # Paths section
    print("PATHS:")
    print(f"  Base Directory: {BASE_DIR}")
    print(f"  Log Directory: {LOG_DIR}")
    print(f"  Quarantine Directory: {QUARANTINE_DIR}")
    print(f"  Safe Directory: {SAFE_DIR}")
    print(f"  Log File: {LOG_FILE}")
    
    # Logging section
    print("\nLOGGING:")
    print(f"  Log Level: {LOG_LEVEL}")
    print(f"  Max Log Size: {MAX_LOG_SIZE / (1024*1024):.1f} MB")
    print(f"  Backup Log Count: {BACKUP_LOG_COUNT}")
    print(f"  Allow Log Clear: {ALLOW_LOG_CLEAR}")
    
    # Scanning section
    print("\nSCANNING:")
    print(f"  Max File Size: {MAX_FILE_SIZE / (1024*1024):.1f} MB")
    print(f"  Scan Timeout: {SCAN_TIMEOUT} seconds")
    
    # ClamAV section
    print("\nCLAMAV:")
    print(f"  ClamAV Enabled: {CLAMAV_ENABLED}")
    print(f"  ClamAV Socket: {CLAMAV_SOCKET}")
    print(f"  ClamAV Fallback: {CLAMAV_FALLBACK}")
    
    # Heuristic section
    print("\nHEURISTIC RULES:")
    print(f"  Suspicious Extensions: {', '.join(SUSPICIOUS_EXTENSIONS)}")
    print(f"  Suspicious Keywords: {', '.join(SUSPICIOUS_KEYWORDS)}")
    print(f"  Suspicious Patterns: {len(SUSPICIOUS_PATTERNS)} patterns")
    
    # Quarantine section
    print("\nQUARANTINE:")
    print(f"  Quarantine Max Days: {QUARANTINE_MAX_DAYS} days")
    
    print("="*60)