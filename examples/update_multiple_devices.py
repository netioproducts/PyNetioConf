"""
Updates the firmware of several devices, each from its own firmware file.

Set DEVICES below, then run it from the PyNetioConf folder with `uv run examples/update_multiple_devices.py`. The
devices are updated one after another, each taking several minutes.
"""

from PyNetioConf import NetioManager

# The host, username, password and firmware file of each device
DEVICES = [
    ("192.168.1.10", "admin", "admin", "/path/to/firmware.package"),
    ("192.168.1.11", "admin", "admin", "/path/to/firmware.package"),
    ("192.168.1.12", "admin", "admin", "/path/to/other_firmware.package"),
    ("192.168.1.13", "admin", "admin", "/path/to/other_firmware.package"),
]

# The manager creates the device objects, and the new ones after the updates
manager = NetioManager()

for host, username, password, firmware_path in DEVICES:
    device = manager.init_device(host, username, password)
    old_version = device.system.get_version()
    # Returns the device object for the new firmware: use it in place of the old one
    device = device.firmware.update(firmware_path)
    new_version = device.system.get_version()
    print(f"Updated {host} from {old_version} to {new_version}")
    device.logout()
