import logging
from pathlib import Path
import re
from config import (
    MAX_FILE_SIZE, 
    SUSPICIOUS_EXTENSIONS, 
    SUSPICIOUS_KEYWORDS, 
    SUSPICIOUS_PATTERNS
)
from .clamav_wrapper import ClamAVScanner
from core.utils import get_file_hash

logger = logging.getLogger('vaultusb.scanner')

class FileScanner:
    def __init__(self, file_manager):
        self.file_manager = file_manager
        self.clamav = ClamAVScanner()
        self.scan_stats = {
            'total_scanned': 0,
            'clean_files': 0,
            'quarantined_files': 0,
            'heuristic_detections': 0,
            'signature_detections': 0,
            'clamav_detections': 0
        }
        
    def scan_device(self, mount_point, device_id):
        """Scan all files on a mounted USB device"""
        mount_path = Path(mount_point)
        if not mount_path.exists():
            logger.error(f"Mount point {mount_point} does not exist")
            return
            
        logger.info(f"Starting scan of device {device_id} at {mount_point}")
        
        # Reset stats for this device scan
        device_stats = {k: 0 for k in self.scan_stats}
        
        # Process all files on the device
        for file_path in mount_path.rglob('*'):
            if file_path.is_file():
                self._process_file(file_path, device_id, device_stats)
                
        # Log scan summary
        logger.info(f"Scan completed for device {device_id}")
        logger.info(
            f"Scanned: {device_stats['total_scanned']} files, "
            f"Clean: {device_stats['clean_files']}, "
            f"Quarantined: {device_stats['quarantined_files']}"
        )
        
        # Update global stats
        for key in self.scan_stats:
            self.scan_stats[key] += device_stats[key]
            
    def _process_file(self, file_path, device_id, stats):
        """Process an individual file through all scanning layers"""
        stats['total_scanned'] += 1
        
        try:
            file_size = file_path.stat().st_size
            if file_size > MAX_FILE_SIZE:
                logger.warning(f"Skipping large file: {file_path.name} ({file_size} bytes)")
                return
                
            logger.info(f"Scanning: {file_path.name}")
            
            # --- Layer 1: Heuristic Analysis ---
            heuristic_result, heuristic_reason = self._heuristic_analysis(file_path)
            if heuristic_result:
                stats['heuristic_detections'] += 1
                logger.warning(f"Heuristic detection: {file_path.name} - {heuristic_reason}")
                if self.file_manager.quarantine_file(file_path, f"Heuristic: {heuristic_reason}", original_path=file_path):
                    stats['quarantined_files'] += 1
                return  # stop processing once quarantined
                
            # --- Layer 2: Signature-based Scanning ---
            signature_result, signature_reason = self._signature_analysis(file_path)
            if signature_result:
                stats['signature_detections'] += 1
                logger.warning(f"Signature detection: {file_path.name} - {signature_reason}")
                if self.file_manager.quarantine_file(file_path, f"Signature: {signature_reason}", original_path=file_path):
                    stats['quarantined_files'] += 1
                return
                
            # --- Layer 3: ClamAV Scanning ---
            if self.clamav.is_available():
                clamav_result, clamav_reason = self.clamav.scan_file(file_path)
                if clamav_result is True:
                    stats['clamav_detections'] += 1
                    logger.warning(f"ClamAV detection: {file_path.name} - {clamav_reason}")
                    if self.file_manager.quarantine_file(file_path, f"ClamAV: {clamav_reason}", original_path=file_path):
                        stats['quarantined_files'] += 1
                    return
                elif clamav_result is None:
                    logger.error(f"ClamAV error scanning {file_path.name}: {clamav_reason}")
                    # Continue to safe copy despite error
                    
            # --- File is clean -> Copy to Safe ---
            if self.file_manager.safe_copy_file(file_path, device_id, original_path=file_path):
                stats['clean_files'] += 1
                
        except Exception as e:
            logger.error(f"Error processing file {file_path}: {e}")
            
    def _heuristic_analysis(self, file_path):
        """Perform heuristic analysis on a file"""
        filename = file_path.name.lower()
        
        # Check file extension
        if any(filename.endswith(ext) for ext in SUSPICIOUS_EXTENSIONS):
            return True, "Suspicious file extension"
            
        # Check for suspicious keywords in filename
        if any(keyword in filename for keyword in SUSPICIOUS_KEYWORDS):
            return True, "Suspicious keyword in filename"
            
        # Check file content patterns (for small files)
        if file_path.stat().st_size < 1024 * 1024:  # 1MB limit
            try:
                with open(file_path, 'rb') as f:
                    content = f.read(4096)  # First 4KB
                    for pattern in SUSPICIOUS_PATTERNS:
                        if re.search(pattern, content):
                            return True, "Suspicious content pattern"
            except Exception:
                pass  # Skip content scanning if unreadable
                
        return False, None
        
    def _signature_analysis(self, file_path):
        """Perform basic signature-based analysis"""
        file_hash = get_file_hash(file_path)
        if not file_hash:
            return False, None
            
        # Example: small set of known bad hashes
        known_bad_hashes = {
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855": "Empty file",
        }
        
        if file_hash in known_bad_hashes:
            return True, f"Known malicious file: {known_bad_hashes[file_hash]}"
            
        return False, None
        
    def get_stats(self):
        """Get overall scanning statistics"""
        return self.scan_stats.copy()
