"""
Reads and switches outputs on three of NETIO's public demo devices.

The demo devices are shared, so other people switch their outputs too. Run it from the PyNetioConf folder with
`uv run examples/usage_example.py`.
"""

# To see what PyNetioConf sends and receives, uncomment these lines. The DEBUG log can hold passwords and keys.
# import logging
# logging.basicConfig(level=logging.DEBUG)

import requests

from PyNetioConf import NetioManager
from PyNetioConf.exceptions import InvalidSocketIndex, ProtocolNotEnabled

# NETIO's public demo devices, which take the user demo with the password demo
DEMO_USERNAME = "demo"
DEMO_PASSWORD = "demo"
DEMO_8QS_HOST = "powerpdu-8qs.netio-products.com"
DEMO_4PS_HOST = "powerpdu-4ps.netio-products.com"
DEMO_4PS_PORT = 22888
DEMO_4C_HOST = "netio-4c.netio-products.com"

# The manager creates the device objects, one session per device and user
manager = NetioManager()

demo_8qs = manager.init_device(DEMO_8QS_HOST, DEMO_USERNAME, DEMO_PASSWORD)
print(f"{demo_8qs.host} output states: {demo_8qs.outputs.get_states()}")
demo_8qs.outputs.set(1, False)
print(f"{demo_8qs.host} output states: {demo_8qs.outputs.get_states()}")
demo_8qs.outputs.set(1, True)
print(f"{demo_8qs.host} output states: {demo_8qs.outputs.get_states()}")

# An output the device doesn't have is refused before anything is sent
try:
    demo_8qs.outputs.set(0, True)
except InvalidSocketIndex as error:
    print(f"Refused: {error}")

# This device's web server listens on another port than 80
demo_4ps = manager.init_device(DEMO_4PS_HOST, DEMO_USERNAME, DEMO_PASSWORD, port=DEMO_4PS_PORT)
demo_4ps.outputs.set(1, True)

demo_4c = manager.init_device(DEMO_4C_HOST, DEMO_USERNAME, DEMO_PASSWORD)
demo_4c.outputs.set(1, True)
# Switches every output of the device
demo_4c.outputs.set_unified(False)
print(f"{demo_4c.host} output states: {demo_4c.outputs.get_states()}")

# PyNetioConf reads the JSON API on firmware older than 5.1.0 only, and only while the API is enabled on the device;
# a read the device refuses or doesn't answer raises an exception of requests
try:
    print(demo_8qs.protocols.json.read(("", ""))["Agent"]["Time"])
except (NotImplementedError, ProtocolNotEnabled, requests.RequestException) as error:
    print(f"JSON API not read: {error!r}")

manager.logout_all()
