import shutil
import logging
from datetime import datetime, timedelta
from pathlib import Path
from config import QUARANTINE_DIR, SAFE_DIR, QUARANTINE_MAX_DAYS
from .utils import get_file_hash, save_json, load_json

# Setup logger for file manager
logger = logging.getLogger("vaultusb.file_manager")
logger.setLevel(logging.INFO)

# Ensure logs directory exists
LOG_DIR = Path("logs")
LOG_DIR.mkdir(exist_ok=True)
SECURITY_LOG = LOG_DIR / "security.log"

# File handler for detailed security log
file_handler = logging.FileHandler(SECURITY_LOG)
file_handler.setLevel(logging.INFO)
formatter = logging.Formatter(
    "%(asctime)s | %(levelname)s | %(message)s", "%Y-%m-%d %H:%M:%S"
)
file_handler.setFormatter(formatter)
if not logger.handlers:
    logger.addHandler(file_handler)


class FileManager:
    def __init__(self):
        self.quarantine_db = QUARANTINE_DIR / "quarantine_db.json"
        self.safe_db = SAFE_DIR / "safe_db.json"
        self._init_directories()

    def _init_directories(self):
        """Initialize required directories and databases"""
        QUARANTINE_DIR.mkdir(exist_ok=True)
        SAFE_DIR.mkdir(exist_ok=True)

        if not self.quarantine_db.exists():
            save_json({}, self.quarantine_db)
        if not self.safe_db.exists():
            save_json({}, self.safe_db)

    def quarantine_file(self, file_path, reason, original_path=None):
        """Move a file to quarantine and record it"""
        try:
            source_path = Path(file_path)
            if not source_path.exists():
                logger.error(f"File to quarantine does not exist: {file_path}")
                return False

            # Gather metadata BEFORE moving
            file_hash = get_file_hash(file_path) or "unknown"
            size = source_path.stat().st_size
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            quarantined_name = f"{timestamp}_{file_hash}_{source_path.name}"
            destination = QUARANTINE_DIR / quarantined_name

            # Move file
            shutil.move(str(source_path), str(destination))

            # Record in DB
            quarantine_db = load_json(self.quarantine_db)
            record = {
                "original_path": str(original_path) if original_path else str(file_path),
                "quarantined_path": str(destination),
                "file_hash": file_hash,
                "reason": reason,
                "timestamp": datetime.now().isoformat(),
                "size": size,
            }
            quarantine_db[file_hash] = record
            save_json(quarantine_db, self.quarantine_db)

            logger.warning(
                f"QUARANTINED | {source_path.name} | Size={size}B | Reason={reason} | Hash={file_hash}"
            )
            return True

        except Exception as e:
            logger.error(f"Error quarantining file {file_path}: {e}")
            return False

    def safe_copy_file(self, file_path, device_id, original_path=None):
        """Copy a safe file to the safe directory"""
        try:
            source_path = Path(file_path)
            if not source_path.exists():
                logger.error(f"File to copy does not exist: {file_path}")
                return False

            # Device-specific subdirectory
            device_dir = SAFE_DIR / device_id
            device_dir.mkdir(exist_ok=True)

            # Copy file
            destination = device_dir / source_path.name
            shutil.copy2(str(source_path), str(destination))

            # Metadata
            file_hash = get_file_hash(file_path) or "unknown"
            size = source_path.stat().st_size

            # Record in DB
            safe_db = load_json(self.safe_db)
            record = {
                "original_path": str(original_path) if original_path else str(file_path),
                "safe_path": str(destination),
                "file_hash": file_hash,
                "device_id": device_id,
                "timestamp": datetime.now().isoformat(),
                "size": size,
            }
            safe_db[file_hash] = record
            save_json(safe_db, self.safe_db)

            logger.info(
                f"CLEAN | {source_path.name} | Size={size}B | Device={device_id} | Hash={file_hash}"
            )
            return True

        except Exception as e:
            logger.error(f"Error copying safe file {file_path}: {e}")
            return False

    def cleanup_quarantine(self):
        """Remove files from quarantine older than max days"""
        try:
            quarantine_db = load_json(self.quarantine_db)
            cutoff = datetime.now() - timedelta(days=QUARANTINE_MAX_DAYS)
            removed_count = 0

            for file_hash, record in list(quarantine_db.items()):
                record_date = datetime.fromisoformat(record["timestamp"])
                if record_date < cutoff:
                    file_path = Path(record["quarantined_path"])
                    if file_path.exists():
                        file_path.unlink()
                    del quarantine_db[file_hash]
                    removed_count += 1

            if removed_count > 0:
                save_json(quarantine_db, self.quarantine_db)
                logger.info(f"Cleaned up {removed_count} old files from quarantine")

            return removed_count

        except Exception as e:
            logger.error(f"Error cleaning up quarantine: {e}")
            return 0

    def get_quarantine_stats(self):
        quarantine_db = load_json(self.quarantine_db)
        return {
            "total_files": len(quarantine_db),
            "total_size": sum(record.get("size", 0) for record in quarantine_db.values()),
        }

    def get_safe_stats(self):
        safe_db = load_json(self.safe_db)
        return {
            "total_files": len(safe_db),
            "total_size": sum(record.get("size", 0) for record in safe_db.values()),
        }

    def list_quarantine(self):
        """List all quarantined files with details"""
        try:
            quarantine_db = load_json(self.quarantine_db)
            quarantined_files = []
            
            for file_hash, record in quarantine_db.items():
                file_path = Path(record["quarantined_path"])
                filename = file_path.name
                
                quarantined_files.append({
                    "filename": filename,
                    "reason": record["reason"],
                    "timestamp": record["timestamp"],
                    "size": record["size"],
                    "original_path": record["original_path"],
                    "file_hash": file_hash
                })
            
            # Sort by timestamp (newest first)
            quarantined_files.sort(key=lambda x: x["timestamp"], reverse=True)
            return quarantined_files
            
        except Exception as e:
            logger.error(f"Error listing quarantine: {e}")
            return []

    def clear_logs(self):
        """Clear security log file"""
        try:
            if SECURITY_LOG.exists():
                SECURITY_LOG.write_text("")
                logger.info("Security log cleared successfully")
                return True
        except Exception as e:
            logger.error(f"Error clearing logs: {e}")
        return False