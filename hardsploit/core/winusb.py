"""winusb.py — Automatic WinUSB driver installation for Windows using wdi-simple."""

import ctypes
import subprocess
import sys
import time
from pathlib import Path


def _get_wdi_simple_path():
    """Return path to the bundled wdi-simple.exe."""
    return Path(__file__).parent.parent / "tools" / "wdi-simple.exe"


def is_windows():
    return sys.platform == "win32"


def _is_admin():
    """Check if the current process has admin privileges."""
    try:
        return ctypes.windll.shell32.IsUserAnAdmin() != 0
    except Exception:
        return False


def install_winusb_driver(vid, pid, name="Hardsploit", silent=True):
    """Install WinUSB driver for a USB device on Windows.

    Uses UAC elevation if not already running as admin.

    Args:
        vid: Vendor ID (int, e.g. 0x0483)
        pid: Product ID (int, e.g. 0xDF11)
        name: Device name for the driver
        silent: If True, suppress wdi-simple output

    Returns:
        True if driver was installed successfully, False otherwise.

    Raises:
        FileNotFoundError: wdi-simple.exe not found.
        RuntimeError: Driver installation failed.
    """
    if not is_windows():
        return True  # No driver install needed on Linux/macOS

    wdi_path = _get_wdi_simple_path()
    if not wdi_path.exists():
        raise FileNotFoundError(
            f"wdi-simple.exe not found at {wdi_path}. "
            "Please install the WinUSB driver manually using Zadig (https://zadig.akeo.ie/)."
        )

    args = (
        f'--vid 0x{vid:04X} --pid 0x{pid:04X} '
        f'--type 0 --name "{name}"'
    )
    if silent:
        args += " --silent"

    if _is_admin():
        # Already admin — run directly
        cmd = f'"{wdi_path}" {args}'
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=60, shell=True)
        if result.returncode != 0:
            raise RuntimeError(
                f"WinUSB driver installation failed (exit code {result.returncode}). "
                f"stderr: {result.stderr.strip()}"
            )
    else:
        # Request UAC elevation via ShellExecuteW
        ret = ctypes.windll.shell32.ShellExecuteW(
            None,          # hwnd
            "runas",       # operation — triggers UAC prompt
            str(wdi_path), # file
            args,          # parameters
            None,          # directory
            0,             # nShowCmd: SW_HIDE
        )
        # ShellExecuteW returns >32 on success, <=32 on failure
        if ret <= 32:
            raise RuntimeError(
                f"Failed to launch WinUSB driver installer with admin privileges (error {ret}). "
                "Please install the WinUSB driver manually using Zadig (https://zadig.akeo.ie/)."
            )
        # Give the elevated process time to complete
        time.sleep(5)

    return True


def ensure_winusb_for_hardsploit():
    """Ensure WinUSB drivers are installed for both Hardsploit device modes.

    Installs WinUSB for:
      - Normal mode: VID 0x0483, PID 0xFFFF
      - DFU mode:    VID 0x0483, PID 0xDF11
    """
    if not is_windows():
        return

    install_winusb_driver(0x0483, 0xDF11, name="Hardsploit DFU")
    install_winusb_driver(0x0483, 0xFFFF, name="Hardsploit")
