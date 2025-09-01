#!/usr/bin/env python3
"""
VaultUSB - USB Device Security Monitoring System
Linux CLI version for monitoring USB devices and scanning files
"""

import sys, os
from console import main

if __name__ == "__main__":
    # Check if running as root (required for USB monitoring)
    if sys.platform == 'linux' and not os.geteuid() == 0:
        print("VaultUSB requires root privileges for USB monitoring.")
        print("Please run with sudo.")
        sys.exit(1)
        
    main()