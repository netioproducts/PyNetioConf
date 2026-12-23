# PyNetioConf

A Python library for configuring, controlling and monitoring NETIO devices, with one API for every device and firmware
version it supports.

PyNetioConf is in beta: its API can still change between releases. The
[changelog](https://github.com/netioproducts/PyNetioConf/blob/main/CHANGELOG.md) lists every change and says which
ones break existing code.

## Supported firmware

| Firmware                     | Support                                                                           |
|------------------------------|-----------------------------------------------------------------------------------|
| 5.1.x to 5.4.x               | Full                                                                              |
| 5.4.0 output groups and NBUS | Experimental until firmware 5.4.0 is released, see Experimental methods below    |
| 5.0.x (beta)                 | Basic, not developed further, to be removed in a future release                   |
| 2.x to 4.x                   | Basic, not developed further                                                      |

A method the device's firmware doesn't have raises `FeatureNotSupported`, and one PyNetioConf doesn't implement for
that firmware raises `NotImplementedError`.

## Installation

PyNetioConf needs Python 3.11 or newer.

### Git

- Clone this repository and install the module from the cloned folder:

```bash
git clone https://github.com/netioproducts/PyNetioConf.git
cd PyNetioConf

# with uv: creates a .venv in the project folder and installs the module into it in editable mode
uv sync

# or with pip: if you can't or don't want to install site-wide packages, create a virtual environment first
python3 -m venv pnc_venv
source pnc_venv/bin/activate
pip3 install -e .
```

- To update, run `git pull` in the `PyNetioConf` folder. Since the package is installed in editable mode, the
  changes are picked up straight away, but to be sure you can rerun `uv sync` (or `pip3 install -e .`).

### Manual

- Alternatively if you don't have git installed, you can download the code as a ZIP file from GitHub by clicking the
  green "Code" button.
- After downloading the code, extract it to a folder and open that location in the terminal.
- Once in the target folder run `uv sync`, or `pip3 install -e .` if you use pip.
    - With pip, if this produces an error or you wish to keep site-wide packages separate, create a virtual
      environment first: `python3 -m venv pnc_venv && source pnc_venv/bin/activate` then run `pip3 install -e .`

### PyPI

```bash
# with uv
uv add PyNetioConf

# or with pip
pip install PyNetioConf
```

This installs the latest stable version. Betas and other pre-releases have to be requested explicitly with
`uv add --prerelease=allow PyNetioConf` or `pip install --pre PyNetioConf`.

## Usage

A `NetioManager` connects to devices and returns a device object for each:

```python
from PyNetioConf import NetioManager

manager = NetioManager()
# One of NETIO's public demo devices
device = manager.init_device("powerpdu-8qs.netio-products.com", "demo", "demo")

print(device.outputs.get_states())
device.outputs.set(1, False)
```

The device's methods are grouped by what they work with: `device.outputs` (with `device.outputs.groups`),
`device.inputs`, `device.measurement`, `device.nbus`, `device.rules`, `device.watchdogs`, `device.pabs`,
`device.schedules`, `device.users`, `device.network`, `device.system`, `device.firmware` and `device.protocols`
(`device.protocols.mqtt`, `device.protocols.snmp` and the other protocols).

Every grouped method is also a method of the device itself, and that one has the full documentation: parameters,
return value, exceptions and differences between firmware versions. `device.outputs.set()` is `device.set_output()`:
read it in `NETIODevice` (`src/PyNetioConf/netio_device.py`) or with `help(device.set_output)`.
`PyNetioConf.groups.GROUPED` maps every method to its group, except `login()`, `logout()` and `ping()`, which have none
(`PyNetioConf.groups.TOP_LEVEL`).

### Example scripts

[examples/](https://github.com/netioproducts/PyNetioConf/tree/main/examples) has scripts for common tasks:

- `usage_example.py` switches outputs on NETIO's public demo devices.
- `update_firmware.py` updates the firmware of one device from a file.
- `update_multiple_devices.py` updates several devices, each from its own firmware file.
- `connect_to_aws_mqtt_with_cert.py` connects a device to AWS IoT Core over MQTT with a client certificate.

Set the constants in the script (the names in UPPER_CASE, such as `DEVICE_IP`, `USERNAME` and `PASSWORD`), then run
it from the `PyNetioConf` folder: `uv run examples/update_firmware.py`, or with pip
`python3 examples/update_firmware.py`.

## Connection options

`manager.init_device(host, username, password, *, keep_alive=True, use_https=False, port=None, **ssl_options)`

- `host`: the device's IP address or host name alone, without a scheme, a path or a port.
- `port`: the port of the device's web server, when it isn't 80 (HTTP) or 443 (HTTPS).
- `keep_alive`: pings the device every 120 s so that its session stays open; on firmware 5.1.x it does nothing.
- `use_https`: connects over HTTPS and secure WebSockets. The device has to run its HTTPS server.

NETIO devices use self-signed certificates, so by default PyNetioConf checks neither the device's certificate nor its
host name, and `use_https=True` silences urllib3's `InsecureRequestWarning` for the whole process. To check them on
firmware 5.1.x and newer, pass a CA certificate and the `ssl_*` keyword arguments:

```python
import ssl

device = manager.init_device(
    "pdu.example.com",
    "admin",
    "password",
    use_https=True,
    ssl_ca_certs="device-ca.pem",
    ssl_cert_reqs=ssl.CERT_REQUIRED,
    ssl_check_hostname=True,
)
```

`help(NetioManager.init_device)` lists the other `ssl_*` arguments. They apply to the WebSocket connection; the HTTPS
requests on firmware 2.x to 4.x and the uploads on 5.1.x never check the certificate. The 5.0.x beta ignores `port`
and the `ssl_*` arguments.

## Sessions

A device has room for only a few sessions, and each device object holds one. Log out when you are done:
`device.logout()` for one device, `manager.logout_all()` for all of a manager's devices. A request after a logout logs
in again. The manager logs its devices out when the program exits, and `init_device()` returns the object it already
has for the same device, user and scheme instead of opening a second session. A second `NetioManager` has device
objects and sessions of its own.

## Methods that restart the device

- `system.reset()`, `system.import_config()` and `network.set_server_settings()` restart the device, wait until it is
  back and log in again.
- `system.load_defaults()` restarts the device twice and logs in as admin with the password admin, which the device
  object uses from then on. The network settings go back to their defaults too: the device can come back at another
  address, and one on Wi-Fi drops off the network.
- `firmware.update()` waits until the device is back from the update and returns a new device object, which can be of
  another class; it logs a warning when the device still runs its old firmware. Use the new object in place of the old
  one: `device = device.firmware.update("firmware.package")`. `firmware.update_online()` and
  `firmware.update_online_incl_low_level()` do the same, and return the device object itself when the update server
  offers no newer firmware.
- `network.set_ethernet_settings()` and disabling SNMP restart the device without waiting for it.

## Errors

PyNetioConf's exceptions are in `PyNetioConf.exceptions`, all subclasses of `NetioException`:

| Exception                    | Raised when                                                                      |
|------------------------------|----------------------------------------------------------------------------------|
| `CommunicationError`         | The device can't be reached or doesn't answer as expected.                       |
| `AuthError`                  | Firmware 5.x refuses the login; firmware 2.x to 4.x raise `CommunicationError`.  |
| `DeviceError`                | The device answers with an error (5.x), given in `code`, `message` and `topic`.  |
| `UnauthorizedError`          | The user lacks a privilege (5.x); also a `DeviceError` and a `PermissionError`.  |
| `FeatureNotSupported`        | The firmware lacks the feature, or the device does (see the method's Raises).    |
| `InvalidParameterValueError` | PyNetioConf refuses a value before sending it, or doesn't support the firmware.  |
| `InvalidSocketIndex`         | The device has no output or input with that number.                              |
| `ElementNotFound`            | The rule, schedule, user or other element doesn't exist.                         |
| `ElementAlreadyExists`       | An element with that name exists already.                                        |
| `ProtocolNotEnabled`         | A protocol or function the method needs isn't enabled on the device.             |

Built-in exceptions are raised too: `PermissionError` when PyNetioConf finds that the user lacks a privilege,
`NotImplementedError` for a method PyNetioConf doesn't implement for the firmware, `TypeError`, `ValueError` or
`FileNotFoundError` for an argument it can't use, and `KeyError` for a reply without the items the method reads. On
firmware 2.x to 4.x some exceptions of `requests` come through as well, such as `requests.exceptions.ReadTimeout` when
the device doesn't answer in time.

```python
from pathlib import Path

from PyNetioConf.exceptions import FeatureNotSupported, InvalidParameterValueError

try:
    device.protocols.mqtt.upload_ca_certificate(Path("ca.pem").read_text())
except FeatureNotSupported:
    print("MQTT with certificates needs firmware 5.0.0 or newer.")
except InvalidParameterValueError as error:
    print(f"Not a PEM certificate: {error}")

try:
    device.outputs.set(1, True)
except PermissionError:
    print("The user may not switch outputs.")
```

## Experimental methods

The output groups (`device.outputs.groups` and `device.outputs.set_group_id()`) and NBUS (`device.nbus`) came with
firmware 5.4.0, which isn't released yet. Their methods may change or go with the release, and on a 5.4.x device the
first call of each in a process warns with `PyNetioConf.experimental.ExperimentalWarning`, a `UserWarning`. To silence
it:

```python
import warnings

from PyNetioConf.experimental import ExperimentalWarning

warnings.filterwarnings("ignore", category=ExperimentalWarning)
```

## Logging

PyNetioConf logs through Python's `logging`, to loggers under `PyNetioConf`, one per module (such as
`PyNetioConf.ESPCore.esp_540_device`). It adds no handlers of its own:

```python
import logging

logging.basicConfig(level=logging.WARNING)
logging.getLogger("PyNetioConf").setLevel(logging.DEBUG)
```

At `DEBUG` it logs every request and reply, which can hold passwords, keys and tokens. The WebSocket frames are logged
only when `PyNetioConf.ESPCore.ws_transport.frames` is set to `DEBUG` itself.

## Issues and suggestions

Report bugs and suggestions in the [issue tracker](https://github.com/netioproducts/PyNetioConf/issues), after checking
that the issue isn't listed already. With a bug, give the device's firmware version, the PyNetioConf version and the
`DEBUG` log of the failing call. Remove passwords, tokens, keys, certificates and addresses from the log before posting
it: it holds the requests as they were sent.
