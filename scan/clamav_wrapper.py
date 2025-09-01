import logging
import time
import socket
from config import CLAMAV_ENABLED, CLAMAV_SOCKET, CLAMAV_FALLBACK

logger = logging.getLogger("vaultusb.clamav")


class ClamAVScanner:
    def __init__(self):
        self.cd = None
        self.connected = False
        self._connect()

    def _connect(self):
        """Connect to ClamAV daemon using pyclamd and a direct socket check"""
        if not CLAMAV_ENABLED:
            logger.warning("ClamAV scanning is disabled in configuration")
            return

        try:
            import pyclamd
        except ImportError:
            logger.warning("pyclamd module not available. ClamAV scanning disabled.")
            self.connected = False
            return

        try:
            # Initialize pyclamd client
            self.cd = pyclamd.ClamdUnixSocket(CLAMAV_SOCKET)

            # Verify socket connectivity
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                s.settimeout(5)
                s.connect(CLAMAV_SOCKET)

            # Send ping
            if self.cd.ping():
                self.connected = True
                logger.info(f"Connected to ClamAV daemon via {CLAMAV_SOCKET}")
            else:
                logger.error("ClamAV ping failed")
                self.connected = False

        except Exception as e:
            logger.error(f"Could not connect to ClamAV: {e}")
            if CLAMAV_FALLBACK:
                logger.info("Continuing without ClamAV (fallback mode)")
            self.connected = False

    def scan_file(self, file_path):
        """
        Scan a file using ClamAV
        Returns: (status, info)
          - status: True = infected, False = clean, None = error
          - info: virus name if infected, error message if error, None if clean
        """
        if not self.connected:
            return None, "ClamAV not connected"

        try:
            start_time = time.time()
            scan_result = self.cd.scan_file(str(file_path))
            duration = time.time() - start_time

            if scan_result is None:
                logger.debug(f"Scanned clean: {file_path} ({duration:.2f}s)")
                return False, None  # clean
            else:
                virus_name = list(scan_result.values())[0][1]
                logger.warning(
                    f"Infected file: {file_path} ({virus_name}) [{duration:.2f}s]"
                )
                return True, virus_name

        except Exception as e:
            logger.error(f"Error scanning file {file_path} with ClamAV: {e}")
            return None, str(e)

    def is_available(self):
        """Check if ClamAV is available"""
        return self.connected
