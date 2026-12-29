"""Safe, non-persistent USB environment check and Jiritsu probe wrapper for Sony ILCE-6600 (FW v1.10).

Safety summary:
  * Default mode (``--check-env``) is 100% offline: it checks Python, pyusb, libusb-package,
    Sony-PMCA-RE, and prism-research imports without scanning or opening any USB device.
  * ``--probe`` (only runs when explicitly requested) performs the safest possible on-camera
    check on a Sony ILCE-6600 (MSC 054C:0D0E -> Service Mode 054C:0336):
      1. Enters Sony Service Mode (054C:0336) and completes the Senser auth handshake.
      2. Sends a single JIRITSU_MOUNT command (cmd_mask=0x4000), which only asks to create the
         empty temporary RAM marker/folder (/tmp/jmode + /tmp/jiritsu).
      3. Immediately unmounts JIRITSU_MOUNT and exits Service Mode (auth.stop()).
    It uploads NO files, runs NO custom code, and writes NOTHING to permanent flash memory.
    A full reboot (unplug USB and remove the battery for ~10 seconds) wipes RAM completely.

Windows driver note (verified directly from Sony-PMCA-RE source):
  * Stage 1 (SonySenserAuthDevice) requires raw USB vendor control requests
    (vendorRequestOut) and raw USB bulk read/write transfers via GenericUsbDriver (libusb).
  * Windows' stock USBSTOR driver (pmca.usb.driver.windows.msc._MscDriver) only supports
    SCSI pass-through (IOCTL_SCSI_PASS_THROUGH_DIRECT) and cannot send vendor control or
    raw bulk transfers.
  * Therefore, on Windows, both 054C:0D0E (Mass Storage) and 054C:0336 (Service Mode)
    need WinUSB bound via Zadig before running ``--probe``.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[1]
PRISM_RESEARCH_DIR = PROJECT_ROOT / "prism-research"
PMCA_DIR = PROJECT_ROOT / "Sony-PMCA-RE"

for _p in (str(PRISM_RESEARCH_DIR), str(PMCA_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from tools.research.jiritsu_ram_install import (  # noqa: E402
    JiritsuRamTarget,
    SONY_VID,
    _run_stage1_enter_service,
    _run_stage2_probe,
)

# Verified ILCE-6600 v1.10 parameters (build 8.2.6.0 / 38114_02.2020071501):
#   - msc_pid=0x0D0E: observed physically on the user's ILCE-6600 in Mass Storage mode.
#   - service_pid=0x0336: Sony Senser Service Mode PID.
#   - cmd_mask=0x4000: verified from unpacked ILCE-6600 libJiritsu.so (jit_thread).
#   - get_file2_parent_traversal_verified=False: not yet tested on physical ILCE-6600.
ILCE_6600_TARGET = JiritsuRamTarget(
    target_id="ILCE-6600",
    model_name="ILCE-6600",
    msc_pid=0x0D0E,
    service_pid=0x0336,
    default_chunk_bytes=16000,
    max_single_packet_bytes=64 * 1024,
    quiet_wait_s=5.0,
    get_file2_parent_traversal_verified=False,
    cmd_mask=0x4000,
    receipt_path="../../tmp_bt/mlv2/receipt",
    stage_prefix="../../tmp_bt/mlv2",
    card_route=False,
)


def run_check_env() -> dict[str, Any]:
    """Offline environment check. Never enumerates or opens any USB device."""
    from tools.camera_debugger import _ensure_pmca_path

    pmca_path = _ensure_pmca_path()

    import libusb_package
    import usb.backend.libusb1 as libusb1
    import usb.core
    import usb.util
    from pmca.usb.driver.generic import GenericUsbDriver
    from pmca.usb.driver.generic.libusb import UsbBackend
    from pmca.usb.sony import SonySenserAuthDevice, SonySenserDevice

    msc_info: dict[str, Any] = {"available": False}
    if sys.platform == "win32":
        try:
            from pmca.usb.driver.windows.msc import MscContext, _MscDriver

            has_vendor_ctrl = hasattr(_MscDriver, "vendorRequestOut")
            is_generic = issubclass(_MscDriver, GenericUsbDriver)
            msc_info = {
                "available": True,
                "class": f"{MscContext.__module__}.{MscContext.__name__}",
                "inherits_generic_usb_driver": is_generic,
                "has_vendor_request_out": has_vendor_ctrl,
                "can_enter_service_mode_on_usbstor": bool(is_generic and has_vendor_ctrl),
            }
        except ImportError as exc:
            msc_src = (pmca_path / "pmca" / "usb" / "driver" / "windows" / "msc.py").read_text(
                encoding="utf-8", errors="ignore"
            ) if pmca_path else ""
            has_vendor_ctrl = "def vendorRequestOut(" in msc_src
            is_generic = "GenericUsbDriver" in msc_src
            msc_info = {
                "available": False,
                "import_note": f"optional Windows-MSC dependency not installed ({exc}); checked Sony-PMCA-RE source directly",
                "inherits_generic_usb_driver": is_generic,
                "has_vendor_request_out": has_vendor_ctrl,
                "can_enter_service_mode_on_usbstor": bool(is_generic and has_vendor_ctrl),
            }

    libusb_path = libusb_package.find_library("libusb-1.0")
    backend = libusb_package.get_libusb1_backend()
    # Confirm the exact loader used by jiritsu_ram_install._load_usb_stack() also works.
    backend_via_find = libusb1.get_backend(find_library=libusb_package.find_library)

    ok = backend is not None and backend_via_find is not None and pmca_path is not None

    return {
        "mode": "check-env",
        "usb_contact": False,
        "ok": ok,
        "python": sys.version.split()[0],
        "platform": sys.platform,
        "pmca_path": str(pmca_path) if pmca_path else None,
        "pyusb_version": getattr(usb, "__version__", "unknown"),
        "usb_core_loaded": usb.core is not None and usb.util is not None,
        "libusb_library_path": str(libusb_path) if libusb_path else None,
        "libusb_backend_ok": backend is not None,
        "libusb_backend_via_find_library_ok": backend_via_find is not None,
        "pmca_imports_ok": all(
            obj is not None
            for obj in (GenericUsbDriver, UsbBackend, SonySenserAuthDevice, SonySenserDevice)
        ),
        "windows_usbstor_check": msc_info,
        "windows_driver_requirement": (
            "Both 054C:0D0E (Mass Storage) and 054C:0336 (Service Mode) require WinUSB via Zadig on Windows "
            "because SonySenserAuthDevice sends raw USB vendor control requests and raw bulk transfers."
            if sys.platform == "win32"
            else "Non-Windows platform"
        ),
        "target": {
            "target_id": ILCE_6600_TARGET.target_id,
            "model_name": ILCE_6600_TARGET.model_name,
            "vid": hex(SONY_VID),
            "msc_pid": hex(ILCE_6600_TARGET.msc_pid),
            "service_pid": hex(ILCE_6600_TARGET.service_pid),
            "cmd_mask": hex(ILCE_6600_TARGET.cmd_mask),
            "get_file2_parent_traversal_verified": ILCE_6600_TARGET.get_file2_parent_traversal_verified,
        },
    }


def run_probe() -> dict[str, Any]:
    """Run the read-only, non-persistent JIRITSU_MOUNT probe against a connected ILCE-6600."""
    from tools.camera_debugger import host_lock

    timings: dict[str, float] = {}
    with host_lock():
        _run_stage1_enter_service(ILCE_6600_TARGET, timings)
        result = _run_stage2_probe(ILCE_6600_TARGET)
    result["timings_s"] = timings
    return result


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="Offline env check (--check-env) and non-persistent Jiritsu probe (--probe) for Sony ILCE-6600."
    )
    group = ap.add_mutually_exclusive_group()
    group.add_argument(
        "--check-env",
        action="store_true",
        help="Offline check only (default): verify packages/imports/target config; never touches USB.",
    )
    group.add_argument(
        "--probe",
        action="store_true",
        help="Physical camera check: enter Service Mode (054C:0336), send JIRITSU_MOUNT, unmount, stop. No upload.",
    )
    args = ap.parse_args(argv)

    if args.probe:
        result = run_probe()
        print(json.dumps(result, indent=2))
        return 0 if result.get("jiritsu_mount_ok") else 2

    result = run_check_env()
    print(json.dumps(result, indent=2))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
