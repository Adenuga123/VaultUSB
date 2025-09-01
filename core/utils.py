import logging
import logging.handlers
from datetime import datetime
from pathlib import Path
import hashlib
import json
from config import LOG_FILE, LOG_LEVEL, LOG_DIR

def setup_logging():
    """Setup logging configuration with both file and console output"""
    # Ensure log directory exists
    LOG_DIR.mkdir(exist_ok=True)
    
    # Create logger
    logger = logging.getLogger('vaultusb')
    logger.setLevel(getattr(logging, LOG_LEVEL))
    
    # Remove existing handlers
    logger.handlers.clear()
    
    # Create formatters
    file_formatter = logging.Formatter(
        '%(asctime)s - %(name)s - %(levelname)s - %(message)s'
    )
    console_formatter = logging.Formatter(
        '%(levelname)s: %(message)s'
    )
    
    # File handler (rotating logs)
    file_handler = logging.handlers.RotatingFileHandler(
        LOG_FILE, maxBytes=5*1024*1024, backupCount=5
    )
    file_handler.setFormatter(file_formatter)
    
    # Console handler
    console_handler = logging.StreamHandler()
    console_handler.setFormatter(console_formatter)
    
    # Add handlers to logger
    logger.addHandler(file_handler)
    logger.addHandler(console_handler)
    
    return logger

def get_file_hash(file_path, algorithm='sha256'):
    """Calculate hash of a file"""
    hash_func = hashlib.new(algorithm)
    try:
        with open(file_path, 'rb') as f:
            for chunk in iter(lambda: f.read(4096), b""):
                hash_func.update(chunk)
        return hash_func.hexdigest()
    except Exception as e:
        logging.error(f"Error calculating hash for {file_path}: {e}")
        return None

def human_readable_size(size_bytes):
    """Convert bytes to human-readable format"""
    if size_bytes == 0:
        return "0B"
    
    units = ['B', 'KB', 'MB', 'GB', 'TB']
    unit_index = 0
    
    while size_bytes >= 1024 and unit_index < len(units) - 1:
        size_bytes /= 1024
        unit_index += 1
        
    return f"{size_bytes:.2f} {units[unit_index]}"

def load_json(file_path):
    """Load JSON data from file"""
    try:
        with open(file_path, 'r') as f:
            return json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        return {}

def save_json(data, file_path):
    """Save data to JSON file"""
    try:
        with open(file_path, 'w') as f:
            json.dump(data, f, indent=2)
        return True
    except Exception as e:
        logging.error(f"Error saving JSON to {file_path}: {e}")
        return False

def show_logs(lines=50):
    """Display recent log entries"""
    try:
        if not LOG_FILE.exists():
            print("No log file found.")
            return False
            
        print(f"\n{'='*60}")
        print(f"RECENT LOGS (last {lines} lines)")
        print(f"{'='*60}")
        
        # Read the last 'lines' from the log file
        with open(LOG_FILE, 'r') as f:
            log_lines = f.readlines()
            
        if not log_lines:
            print("Log file is empty.")
            return True
            
        # Show the last 'lines' entries
        start_idx = max(0, len(log_lines) - lines)
        for line in log_lines[start_idx:]:
            print(line.strip())
            
        print(f"{'='*60}")
        return True
        
    except Exception as e:
        print(f"Error reading logs: {e}")
        return False

def clear_logs():
    """Clear the main log file"""
    try:
        if LOG_FILE.exists():
            # Create a backup before clearing
            backup_file = LOG_DIR / f"vaultusb.log.backup.{datetime.now().strftime('%Y%m%d_%H%M%S')}"
            if LOG_FILE.stat().st_size > 0:
                import shutil
                shutil.copy2(LOG_FILE, backup_file)
            
            # Clear the log file
            with open(LOG_FILE, 'w') as f:
                f.write("")
            
            print(f"Logs cleared. Backup saved as: {backup_file.name}")
            return True
        else:
            print("No log file to clear.")
            return False
            
    except Exception as e:
        print(f"Error clearing logs: {e}")
        return False