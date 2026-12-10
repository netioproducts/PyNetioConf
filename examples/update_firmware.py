"""
Updates the firmware of one device from a firmware file.

Set the constants below, then run it from the PyNetioConf folder with `uv run examples/update_firmware.py`. The update
takes several minutes, and the device restarts and can't be reached in between.
"""

from PyNetioConf import NetioManager

DEVICE_IP = "192.168.1.17"
USERNAME = "admin"
PASSWORD = "admin"
FIRMWARE_PATH = "/path/to/firmware/file.package"

# The manager creates the device object, and the new one after the update
manager = NetioManager()
device = manager.init_device(DEVICE_IP, USERNAME, PASSWORD)

print(f"Output states: {device.outputs.get_states()}")
print(f"Firmware before the update: {device.system.get_version_detailed()}")

# Returns the device object for the new firmware, which can be of another class: use it in place of the old one
device = device.firmware.update(FIRMWARE_PATH)
print(f"Firmware after the update: {device.system.get_version_detailed()}")

device.logout()
