# core/usb_watcher.py
import pyudev
import psutil
import threading
import time
from pathlib import Path
import logging
import subprocess
import os
import glob
import shutil
from typing import Dict, Optional, Set, Tuple

logger = logging.getLogger('vaultusb.usb_watcher')

# Optional configuration knobs (picked from config.py if present)
try:
    from config import (
        MOUNT_TIMEOUT,           # total seconds to wait for mounts/partitions
        MOUNT_POLL_INTERVAL,     # sleep interval between polls
        MOUNT_ROOT,              # where to manually mount if not using udisksctl
        PREFER_UDISKSCTL,        # try udisksctl first (recommended for non-root)
        MAX_PARTITIONS_WAIT,     # extra seconds to wait for partitions after a disk add
    )
except Exception:
    # Reasonable defaults
    MOUNT_TIMEOUT = 15
    MOUNT_POLL_INTERVAL = 0.5
    MOUNT_ROOT = "/mnt/vaultusb"
    PREFER_UDISKSCTL = True
    MAX_PARTITIONS_WAIT = 5


class USBWatcher:
    """
    Robust USB storage watcher that:
      - Debounces noisy udev events
      - Prefers udisksctl (non-root) and falls back to mount (root)
      - Waits (configurable) for automount or partitions to appear
      - Detects filesystems with blkid/lsblk
      - Tracks mountpoints it created and unmounts on removal
      - Avoids duplicate scans on the same device/mount
    """

    def __init__(self, scan_callback):
        self.context = pyudev.Context()
        self.monitor = pyudev.Monitor.from_netlink(self.context)
        self.monitor.filter_by(subsystem='block')
        self.scan_callback = scan_callback

        self.running = False
        self.observer: Optional[threading.Thread] = None

        # Device identity tracking
        self.known_devices: Set[str] = set()               # device_id strings
        self.device_nodes_by_id: Dict[str, Set[str]] = {}  # device_id -> { /dev/sdc, /dev/sdc1, ... }

        # Mount tracking (so we can unmount what we mounted)
        self.mounts_by_devnode: Dict[str, str] = {}        # /dev/sdc1 -> /mount/point
        self.mounted_by_us: Set[str] = set()               # mount points created by this watcher

        # Scan dedupe: device_id -> { mount_points_scanned }
        self.scanned_mounts_by_id: Dict[str, Set[str]] = {}

        # Event debounce: devnode -> last_timestamp
        self._last_event_time: Dict[str, float] = {}

        # Config
        self.mount_timeout = max(1, int(MOUNT_TIMEOUT))
        self.mount_poll = max(0.1, float(MOUNT_POLL_INTERVAL))
        self.mount_root = Path(MOUNT_ROOT)
        self.prefer_udisks = bool(PREFER_UDISKSCTL)
        self.partitions_wait = max(0, int(MAX_PARTITIONS_WAIT))

        # Tools availability
        self.has_udisksctl = shutil.which('udisksctl') is not None
        self.has_findmnt = shutil.which('findmnt') is not None
        self.has_lsblk = shutil.which('lsblk') is not None

        # Ensure manual mount root exists
        try:
            self.mount_root.mkdir(parents=True, exist_ok=True)
        except Exception as e:
            logger.warning(f"Could not ensure mount root {self.mount_root}: {e}")

    # ------------------------- lifecycle -------------------------

    def start(self):
        if self.running:
            logger.warning("USB watcher is already running")
            return
        self.running = True
        self.observer = threading.Thread(target=self._monitor_devices, name="USBWatcher")
        self.observer.daemon = True
        self.observer.start()
        logger.info("USB monitoring started")

    def stop(self):
        self.running = False
        if self.observer:
            self.observer.join(timeout=2)
        logger.info("USB monitoring stopped")

    # ------------------------- core monitoring -------------------------

    def _monitor_devices(self):
        try:
            for device in iter(self.monitor.poll, None):
                if not self.running:
                    break
                self._handle_device_event(device)
        except Exception as e:
            logger.error(f"Error in device monitoring: {e}")

    def _handle_device_event(self, device):
        device_name = device.get('DEVNAME')  # e.g. /dev/sdc or /dev/sdc1
        device_id = device.get('ID_SERIAL_SHORT', device.get('ID_MODEL', 'unknown'))
        action = device.action

        if not device_name:
            return

        # Debounce noisy events from same devnode
        now = time.time()
        last = self._last_event_time.get(device_name, 0)
        if now - last < 0.2:
            return
        self._last_event_time[device_name] = now

        if self._is_storage_device(device):
            if action == 'add':
                self._handle_device_add(device_name, device_id, device)
            elif action == 'remove':
                self._handle_device_remove(device_name, device_id)
            elif action == 'change':
                logger.debug(f"Device changed: {device_id} at {device_name}")

    def _is_storage_device(self, device) -> bool:
        devtype = device.get('DEVTYPE')
        if devtype not in ('disk', 'partition'):
            return False
        # Prefer explicit USB signal
        if device.get('ID_BUS') in ('usb', 'ata'):
            return True
        # Fallback: any USB identifiers
        if device.get('ID_USB_DRIVER') or device.get('ID_USB_INTERFACES'):
            return True
        return False

    # ------------------------- add/remove handlers -------------------------

    def _handle_device_add(self, devnode: str, device_id: str, device):
        # track device_id <-> devnodes
        self.known_devices.add(device_id)
        self.device_nodes_by_id.setdefault(device_id, set()).add(devnode)
        logger.info(f"New USB device detected: {device_id} at {devnode}")

        self._handle_storage_device(devnode, device_id, device)

    def _handle_storage_device(self, devnode: str, device_id: str, device):
        devtype = device.get('DEVTYPE')
        if devtype == 'disk':
            self._handle_disk(devnode, device_id)
        elif devtype == 'partition':
            self._handle_partition(devnode, device_id)
        else:
            logger.warning(f"Unknown device type {devtype} for {devnode}")

    def _handle_disk(self, disk_node: str, device_id: str):
        # Give udev a moment to create partition nodes (some sticks announce "disk" first)
        end_wait = time.time() + self.partitions_wait
        while time.time() < end_wait:
            parts = self._find_partitions(disk_node)
            if parts:
                break
            time.sleep(0.25)

        partitions = self._find_partitions(disk_node)
        if partitions:
            logger.info(f"Found {len(partitions)} partitions for disk {disk_node}")
            for p in partitions:
                self._handle_partition(p, device_id)
            return

        # No partitions. Maybe filesystem is directly on the whole disk?
        has_fs, fs_type = self._probe_fs_type(disk_node)
        if has_fs:
            logger.info(f"Disk {disk_node} has direct filesystem (no partitions)")
            self._handle_partition(disk_node, device_id, fs_hint=fs_type)
            return

        logger.warning(f"No partitions or filesystem detected on {disk_node}. Skipping mount.")

    def _handle_partition(self, part_node: str, device_id: str, fs_hint: Optional[str] = None):
        # First, try to detect if it got auto-mounted by desktop/udisks
        mount_point = self._wait_for_automount(part_node)
        if mount_point:
            logger.info(f"Device {part_node} auto-mounted at: {mount_point}")
            self._record_mount(part_node, mount_point, created=False)
            self._maybe_trigger_scan(device_id, mount_point)
            return

        # Try manual mounting
        logger.warning(f"Could not find mount point for {part_node}, attempting to mount")
        mount_point = self._mount_device(part_node, fs_hint=fs_hint)
        if mount_point:
            logger.info(f"Mounted {part_node} at: {mount_point}")
            self._record_mount(part_node, mount_point, created=True)
            self._maybe_trigger_scan(device_id, mount_point)
        else:
            logger.error(f"Failed to mount {part_node}")

    def _handle_device_remove(self, devnode: str, device_id: str):
        # Best-effort unmount if we know about this devnode
        mnt = self.mounts_by_devnode.pop(devnode, None)
        if mnt:
            self._unmount_device(devnode, mnt)

        # Clean tracking
        if device_id in self.known_devices:
            # remove devnode from mapping
            nodes = self.device_nodes_by_id.get(device_id, set())
            if devnode in nodes:
                nodes.remove(devnode)
            # if this was the last node, drop device_id
            if not nodes:
                self.device_nodes_by_id.pop(device_id, None)
                self.scanned_mounts_by_id.pop(device_id, None)
                self.known_devices.remove(device_id)
            logger.info(f"USB device removed: {device_id}")
        else:
            logger.debug(f"Unknown device removed: {device_id}")

    # ------------------------- mount helpers -------------------------

    def _record_mount(self, devnode: str, mount_point: str, created: bool):
        self.mounts_by_devnode[devnode] = mount_point
        if created:
            self.mounted_by_us.add(mount_point)

    def _maybe_trigger_scan(self, device_id: str, mount_point: str):
        scanned = self.scanned_mounts_by_id.setdefault(device_id, set())
        if mount_point in scanned:
            logger.debug(f"Skipping duplicate scan for {device_id} at {mount_point}")
            return
        scanned.add(mount_point)

        scan_thread = threading.Thread(
            target=self.scan_callback,
            args=(mount_point, device_id),
            name=f"Scan-{device_id}"
        )
        scan_thread.daemon = True
        scan_thread.start()

    def _unmount_device(self, devnode: str, mount_point: str):
        # If we mounted it, try to unmount via udisksctl first; else generic umount
        try:
            if self.has_udisksctl:
                res = subprocess.run(
                    ['udisksctl', 'unmount', '-b', devnode],
                    capture_output=True, text=True, timeout=8
                )
                if res.returncode == 0:
                    logger.info(f"Unmounted {devnode} via udisksctl")
                else:
                    # fallback
                    subprocess.run(['umount', mount_point], capture_output=True, text=True, timeout=8)
                    logger.info(f"Unmounted {devnode} via umount fallback")
            else:
                subprocess.run(['umount', mount_point], capture_output=True, text=True, timeout=8)
                logger.info(f"Unmounted {devnode} via umount")
        except Exception as e:
            logger.warning(f"Failed to unmount {devnode} ({mount_point}): {e}")

        # Clean manual mountpoint if we created it
        if mount_point in self.mounted_by_us:
            try:
                self.mounted_by_us.remove(mount_point)
                # Remove dir if empty
                p = Path(mount_point)
                if p.exists():
                    try:
                        p.rmdir()
                    except OSError:
                        # not empty, leave it
                        pass
            except Exception:
                pass

    def _mount_device(self, devnode: str, fs_hint: Optional[str] = None) -> Optional[str]:
        """
        Prefer udisksctl (works as non-root). If unavailable or it fails,
        attempt manual mount (requires root). fs_hint is used only for manual mount.
        """
        # Try udisksctl first if desired and available
        if self.prefer_udisks and self.has_udisksctl:
            try:
                res = subprocess.run(
                    ['udisksctl', 'mount', '--no-user-interaction', '-b', devnode],
                    capture_output=True, text=True, timeout=12
                )
                if res.returncode == 0:
                    # Output like: "Mounted /dev/sdc1 at /media/user/LABEL."
                    # Parse last path-looking token
                    mp = self._parse_mount_point_from_udisk_output(res.stdout)
                    if mp:
                        return mp
                    # Fallback: check lsblk/findmnt
                    mp = self._find_mount_point(devnode)
                    if mp:
                        return mp
                else:
                    logger.warning(f"udisksctl mount failed: {res.stderr.strip()}")
            except Exception as e:
                logger.warning(f"udisksctl mount exception for {devnode}: {e}")

        # Manual mount (root required)
        try:
            self.mount_root.mkdir(parents=True, exist_ok=True)
            mount_point = self.mount_root / os.path.basename(devnode)
            mount_point.mkdir(exist_ok=True)

            # Best effort: if no fs_hint, probe
            fs_type = fs_hint
            if not fs_type:
                ok, fs_type = self._probe_fs_type(devnode)
                if not ok:
                    logger.warning(f"No filesystem detected on {devnode}; manual mount likely to fail")
                    # We'll still try mount without -t, which can auto-detect sometimes

            cmd = ['mount']
            if fs_type:
                cmd += ['-t', fs_type]
            cmd += [devnode, str(mount_point)]

            res2 = subprocess.run(cmd, capture_output=True, text=True, timeout=12)
            if res2.returncode == 0:
                return str(mount_point)
            else:
                logger.error(f"mount failed for {devnode}: {res2.stderr.strip()}")
        except Exception as e:
            logger.error(f"Error mounting {devnode}: {e}")

        return None

    def _parse_mount_point_from_udisk_output(self, out: str) -> Optional[str]:
        # Look for the first absolute path in output
        for token in out.replace("\n", " ").split():
            if token.startswith("/"):
                return token.rstrip(".")
        return None

    def _wait_for_automount(self, devnode: str) -> Optional[str]:
        """
        Wait up to self.mount_timeout for the system/desktop to automount.
        """
        deadline = time.time() + self.mount_timeout
        while time.time() < deadline:
            mp = self._find_mount_point(devnode)
            if mp:
                return mp
            time.sleep(self.mount_poll)
        return None

    # ------------------------- discovery helpers -------------------------

    def _find_partitions(self, disk_node: str) -> list:
        """
        Discover partition devnodes for /dev/sdX, /dev/mmcblkN, /dev/nvme0n1, etc.
        """
        parts = []

        # sdX1..15
        for i in range(1, 16):
            p = f"{disk_node}{i}"
            if Path(p).exists():
                parts.append(p)

        # mmcblk0p1.., nvme0n1p1..
        if not parts:
            base = os.path.basename(disk_node)
            if base.startswith('mmcblk') or base.startswith('nvme'):
                for i in range(1, 16):
                    p = f"{disk_node}p{i}"
                    if Path(p).exists():
                        parts.append(p)

        return parts

    def _probe_fs_type(self, devnode: str) -> Tuple[bool, Optional[str]]:
        """
        Use blkid to detect filesystem type. Returns (has_fs, fs_type).
        """
        try:
            res = subprocess.run(
                ['blkid', '-o', 'value', '-s', 'TYPE', devnode],
                capture_output=True, text=True, timeout=6
            )
            if res.returncode == 0:
                fs = res.stdout.strip()
                if fs:
                    return True, fs
        except Exception as e:
            logger.debug(f"blkid error on {devnode}: {e}")

        # As a fallback, try lsblk if available
        if self.has_lsblk:
            try:
                res2 = subprocess.run(
                    ['lsblk', '-no', 'FSTYPE', devnode],
                    capture_output=True, text=True, timeout=6
                )
                if res2.returncode == 0:
                    fs = res2.stdout.strip()
                    if fs:
                        return True, fs
            except Exception:
                pass

        return False, None

    def _find_mount_point(self, devnode: str) -> Optional[str]:
        """
        Try several methods (psutil, /proc/mounts, findmnt, lsblk, glob in common dirs)
        to locate where a given devnode is mounted.
        """
        # 1) psutil
        for p in psutil.disk_partitions(all=True):
            if p.device == devnode:
                return p.mountpoint

        # 2) /proc/mounts
        try:
            with open('/proc/mounts', 'r') as f:
                for line in f:
                    parts = line.split()
                    if len(parts) >= 2 and parts[0] == devnode:
                        return parts[1]
        except Exception:
            pass

        # 3) findmnt
        if self.has_findmnt:
            try:
                res = subprocess.run(
                    ['findmnt', '-n', '-o', 'TARGET', '--source', devnode],
                    capture_output=True, text=True, timeout=5
                )
                if res.returncode == 0 and res.stdout.strip():
                    return res.stdout.strip()
            except Exception:
                pass

        # 4) lsblk mountpoint column
        if self.has_lsblk:
            try:
                res2 = subprocess.run(
                    ['lsblk', '-no', 'MOUNTPOINT', devnode],
                    capture_output=True, text=True, timeout=5
                )
                if res2.returncode == 0:
                    mp = res2.stdout.strip()
                    if mp:
                        return mp
            except Exception:
                pass

        # 5) Common directories (best-effort)
        common_paths = [
            f"/media/*/{os.path.basename(devnode)}",
            f"/media/*/*",
            f"/mnt/*/{os.path.basename(devnode)}",
            f"/mnt/*",
            f"/run/media/*/{os.path.basename(devnode)}",
            f"/run/media/*/*",
        ]
        for pattern in common_paths:
            for match in glob.glob(pattern):
                if self._is_devnode_mounted_at(match, devnode):
                    return match

        return None

    def _is_devnode_mounted_at(self, mount_point: str, devnode: str) -> bool:
        try:
            if self.has_findmnt:
                res = subprocess.run(
                    ['findmnt', '-n', '-o', 'SOURCE', mount_point],
                    capture_output=True, text=True, timeout=3
                )
                return res.returncode == 0 and devnode in res.stdout
            # Fallback: check /proc/mounts
            with open('/proc/mounts', 'r') as f:
                for line in f:
                    parts = line.split()
                    if len(parts) >= 2 and parts[1] == mount_point and parts[0] == devnode:
                        return True
        except Exception:
            pass
        return False

    # ------------------------- public -------------------------

    def get_current_devices(self):
        return list(self.known_devices)
