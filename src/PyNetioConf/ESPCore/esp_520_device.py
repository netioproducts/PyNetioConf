"""
ESP520Device, the device class for firmware 5.2.x.
"""

import atexit
import io
import json
import os
import sys
from collections import deque
from pathlib import Path
from time import perf_counter, time

from ..constants import (
    DEFAULT_KEEP_ALIVE_QUEUE_LEN,
    DEFAULT_REQUEST_QUEUE_LEN,
    EVENT_QUEUE_LEN,
    SYSTEM_RESET_TIMEOUT,
    UPLOAD_RESTART_REPLY_TIMEOUT,
)

if sys.version_info >= (3, 12):
    from typing import Any, override
else:
    from typing import Any

    from typing_extensions import override

import logging
import threading

from .. import NetioManager
from ..exceptions import CommunicationError, DeviceError, ElementNotFound
from ..latency import LatencyStats
from ..netio_device import NETIODevice
from . import ws_api
from .esp_500_device import ESP500Device, _check_pem, _load_config_file
from .ws_transport import Connection


class ESP520Device(ESP500Device):
    """
    Controls a device with firmware 5.2.x, and is the base of the classes for newer 5.x firmware.

    From 5.2.x on, files are uploaded over the WebSocket; `system.import_config()` and `firmware.update()` also work
    over HTTPS, and `system.reset()` and `system.locate()` are supported. `system.export_config()` reads the
    configuration group by group and returns it as `{<group>: {<group>: ...}}`, the form 5.2.x and newer import.
    `ping()` sends a ping, and the keep-alive pings the device every 120 s.
    """

    _config_servers_path: tuple[str, ...] = ("network", "network", "servers")
    # The groups export_config() reads, each from export/config/<group>
    _export_groups: tuple[str, ...] = (
        "inputs",
        "network",
        "outputs",
        "PAB",
        "protocols",
        "rules",
        "schedules",
        "system",
        "users",
        "wdtpingers",
        "mqtt",
    )

    def __init__(
        self,
        host: str,
        username: str,
        password: str,
        sn_number: str,
        hostname: str,
        *,
        keep_alive: bool = True,
        netio_manager: NetioManager | None = None,
        use_https: bool = False,
        **kwargs: Any,
    ):
        """
        Creates the device object for a device with firmware 5.2.x or 5.3.x.

        NetioManager.init_device() normally creates it: it detects the firmware version, opens and authenticates the
        WebSocket connection, and passes that connection state in through kwargs. The init doesn't call
        ESP500Device's, and ESP500Device and ESP540Device have copies of it: a change goes into all three.

        Parameters
        ----------
        host : str
            IP address or host name of the device, without any URL parts such as 'http://'.
        username : str
            Username to log in with. Many methods need privileges beyond can_login.
        password : str
            Password for the user.
        sn_number : str
            Serial number of the device. When it is empty, as NetioManager passes it, the init reads it from the
            device: NetioManager tells devices apart by it.
        hostname : str
            Network host name of the device. NetioManager passes an empty string; the 5.x classes don't use it.
        keep_alive : bool
            If True, a background thread pings the device every 120 seconds to keep the WebSocket session open.
        netio_manager : NetioManager | None
            The NetioManager instance the device belongs to. Used after a firmware update to replace the object
            with the class that matches the new firmware version.
        use_https : bool
            Communicate over HTTPS and secure WebSockets (wss://) instead of HTTP and ws://. HTTPS must be enabled
            on the device. Also silences urllib3's InsecureRequestWarning, since devices use self-signed
            certificates.
        **kwargs : Any
            Connection state handed over by NetioManager. None of these are required when creating the object by
            hand, but without them the init opens and authenticates a new connection itself.

            ws_connection : ws_transport.Connection | None
                An open WebSocket connection to the device. If None, a new connection is opened on login.
                Default None.
            is_ws_auth : bool
                Whether ws_connection is already authenticated. If True the login step is skipped, otherwise the
                init logs in with username and password. Default False.
            ws_req_id : int
                The next request ID to use, so that IDs continue from the requests already sent on
                ws_connection. Default 0.
            ws_helo_data : dict[str, Any]
                The device's full reply to the initial HELO request, which carries the public key used for password
                hashing. If not given, a new HELO request is sent. Default None.
            device_version : tuple[int, int, int]
                Firmware version of the device as (major, minor, patch). Also selects the API dialect: on 5.4.x and
                newer, requests use GET instead of SUBSCRIBE. Default (5, 2, 0).
            port : int | None
                The port of the device's web server, None for the scheme's own, 80 or 443. Default None.
            ssl_options : dict[str, Any]
                The TLS settings whenever the connection is (re)opened over wss://: "context", an ssl.SSLContext,
                or without it the keys ws_transport.ssl_context_of() takes.
                NetioManager builds this from the ssl_* keyword arguments of init_device. Default {}.
        """
        self.host = host
        self.username = username
        self.password = password
        self.sn_number = sn_number
        self.hostname = hostname
        self.session_id = ""
        self.supported_features: dict[str, Any] = dict()
        self.output_count = 4
        self.user_permissions: list[str] = list()
        self._keep_alive_flag = keep_alive
        self.ws_req_id = kwargs.get("ws_req_id", 0)
        self.use_https = use_https
        self.port: int | None = kwargs.get("port")
        self.version = kwargs.get("device_version", (5, 2, 0))
        if use_https:
            from urllib3 import disable_warnings
            from urllib3.exceptions import InsecureRequestWarning

            disable_warnings(category=InsecureRequestWarning)

        # The last replies the connection read, the PONGs apart from the rest
        self._request_queue = deque(maxlen=DEFAULT_REQUEST_QUEUE_LEN)
        self._pong_queue = deque(maxlen=DEFAULT_KEEP_ALIVE_QUEUE_LEN)
        self._ws_lock = threading.RLock()
        self._event_queue = deque(maxlen=EVENT_QUEUE_LEN)
        self._events_dropped = 0
        self._event_condition = threading.Condition()
        self._subscriptions = set()
        self._latency = LatencyStats()
        self._on_wifi = False
        self._delay_factor = 1.0
        # Last answer of get_firmware_updates_list() and its perf_counter() time, reused for FIRMWARE_LIST_CACHE_TIME
        self._firmware_list: list[dict[str, Any]] | None = None
        self._firmware_list_time = 0.0

        self.ws: Connection | None = kwargs.get("ws_connection", None)
        ws_api.connection_opened(self)
        self.logger = logging.getLogger(__name__)
        self.ssl_options: dict[str, Any] = kwargs.get("ssl_options") or {}
        if kwargs.get("is_ws_auth", False):
            self.session_id = "TODO AUTH"
        else:
            self.session_id = self.login(username, password)
        try:
            self.user_permissions = self.get_user_privileges(username)
        except (CommunicationError, DeviceError, ElementNotFound):
            self.logger.warning(
                f"Couldn't read the privileges of user {username} on device {self.host}, user_permissions is empty."
            )
        self._ka_thread: threading.Timer | None = None
        if keep_alive:
            self._ka_thread = threading.Timer(120, self._keep_alive)
            self._ka_thread.daemon = True
            self._ka_thread.start()
        atexit.register(self._cleanup)

        # Logger of the module the class is defined in, so it stays under the package hierarchy for subclasses too
        self.logger = logging.getLogger(type(self).__module__)
        self.netio_manager = netio_manager

        _system_info = self.get_system_info()
        # NetioManager creates the object before the serial number is known, and tells devices apart by it
        if not self.sn_number and "deviceSN" in _system_info:
            self.sn_number = str(_system_info["deviceSN"])
        self.output_count = _system_info["outputCount"]
        self.input_count = _system_info["inputCount"]
        self.supported_features["wifi"] = _system_info["wifiSupport"]
        self.supported_features["eth"] = _system_info["ethSupport"]
        self._on_wifi = bool(_system_info["wifiSupport"]) and self._detect_wifi()
        self._ws_helo_data = kwargs.get("ws_helo_data") or ws_api.send_request(self, "HELO")

    # Since 5.2.0 the upload topics reply with an uploadId, and the file goes over the WebSocket through upload/chunk
    @override
    def upload_mqtt_client_key(self, key: str) -> None:
        content = _check_pem(key, "MQTT client key", private_key=True)
        ws_type = "SET"
        ws_topic = "protocols/mqtt/clientkeyupload"
        ws_data: dict[str, Any] = {}

        self.logger.debug(f"Uploading MQTT client key to device {self.host}.")
        upload_id = ws_api.send_request(self, ws_type, ws_topic, ws_data)["data"]["uploadId"]
        ws_api.upload_file(self, io.BytesIO(content), upload_id)

    @override
    def upload_mqtt_ca_certificate(self, ca: str) -> None:
        content = _check_pem(ca, "MQTT CA certificate", private_key=False)
        ws_type = "SET"
        ws_topic = "protocols/mqtt/cacertupload"
        ws_data: dict[str, Any] = {}

        self.logger.debug(f"Uploading MQTT CA certificate to device {self.host}.")
        upload_id = ws_api.send_request(self, ws_type, ws_topic, ws_data)["data"]["uploadId"]
        ws_api.upload_file(self, io.BytesIO(content), upload_id)

    @override
    def upload_mqtt_client_certificate(self, cert: str) -> None:
        content = _check_pem(cert, "MQTT client certificate", private_key=False)
        ws_type = "SET"
        ws_topic = "protocols/mqtt/clientcertupload"
        ws_data: dict[str, Any] = {}

        self.logger.debug(f"Uploading MQTT client certificate to device {self.host}.")
        upload_id = ws_api.send_request(self, ws_type, ws_topic, ws_data)["data"]["uploadId"]
        ws_api.upload_file(self, io.BytesIO(content), upload_id)

    @override
    def upload_https_private_key(self, keyfile: str) -> None:
        ws_type = "SET"
        ws_topic = "system/srvkeyupload"
        ws_data: dict[str, Any] = {}

        with open(keyfile, "rb") as file:
            content = _check_pem(file.read(), "HTTPS private key", private_key=True)
        self.logger.debug(f"Uploading HTTPS private key to device {self.host}.")
        upload_id = ws_api.send_request(self, ws_type, ws_topic, ws_data)["data"]["uploadId"]
        ws_api.upload_file(self, io.BytesIO(content), upload_id)

    @override
    def upload_https_certificate(self, certfile: str) -> None:
        ws_type = "SET"
        ws_topic = "system/srvcertupload"
        ws_data: dict[str, Any] = {}

        with open(certfile, "rb") as file:
            content = _check_pem(file.read(), "HTTPS certificate", private_key=False)
        self.logger.debug(f"Uploading HTTPS certificate to device {self.host}.")
        upload_id = ws_api.send_request(self, ws_type, ws_topic, ws_data)["data"]["uploadId"]
        ws_api.upload_file(self, io.BytesIO(content), upload_id)

    @override
    def update_firmware(self, file: str | os.PathLike[str] | io.BufferedIOBase) -> NETIODevice:
        ws_type = "SET"
        ws_topic = "system/fwupdate"
        ws_data: dict[str, Any] = {}

        if isinstance(file, (str, os.PathLike)):
            with open(file, "rb") as firmware_file:
                return self.update_firmware(firmware_file)
        if not isinstance(file, io.BufferedIOBase):
            raise TypeError(
                f"Unsupported file type {type(file).__name__}, expected a path or a file opened in binary mode."
            )

        if self._ka_thread:
            self._ka_thread.cancel()
            self._ka_thread.join()

        before = self._firmware_running()
        self.logger.debug(f"Uploading firmware to device {self.host}")
        requested = perf_counter()
        upload_id = ws_api.send_request(self, ws_type, ws_topic, ws_data)["data"]["uploadId"]
        ws_api.upload_file(self, file, upload_id, last_reply_timeout=UPLOAD_RESTART_REPLY_TIMEOUT)
        self.logger.debug(f"Uploaded firmware to device {self.host}")
        return self._device_after_firmware_upload(requested, before)

    @override
    def import_config(self, file: str | os.PathLike[str] | io.BufferedIOBase | io.TextIOBase, **kwargs: Any):
        ws_type = "SET"
        ws_topic = "system/cfgimport"
        ws_data = {}

        if isinstance(file, (str, os.PathLike)):
            with open(file, "rb") as config_file:
                return self.import_config(config_file, **kwargs)
        data = _load_config_file(file)
        web_server = self._web_server_after_import(data)
        # UTF-8, not \u escapes, which the firmware doesn't handle when about 150 characters follow
        file = io.BytesIO(json.dumps(data, ensure_ascii=False).encode("utf-8"))

        self.logger.debug(f"Importing configuration to host {self.host}")
        if self._ka_thread:
            self._ka_thread.cancel()
            self._ka_thread.join()
        upload_id = ws_api.send_request(self, ws_type, ws_topic, ws_data)["data"]["uploadId"]
        requested = perf_counter()
        ws_api.upload_file(self, file, upload_id, last_reply_timeout=UPLOAD_RESTART_REPLY_TIMEOUT)
        self._log_in_after_import(requested, web_server, **kwargs)

    @override
    def ping(self) -> bool:
        ws_type = "PING"
        start_time = time()
        ws_api.send_request(self, ws_type)
        end_time = time()
        self.logger.debug(f"Pinged device {self.host}, response time {(end_time - start_time) * 1000:.0f} ms")
        return True

    @override
    def export_config(self, save_file: str | None = None) -> dict[str, Any]:
        ws_type = "SET"
        ws_data: dict[str, Any] = {}

        config_export: dict[str, Any] = dict()

        for config_group in self._export_groups:
            ws_topic = f"export/config/{config_group}"
            self.logger.debug(f"Exporting configuration for {config_group} from device {self.host}")
            group_data = ws_api.send_request(self, ws_type, ws_topic, ws_data).get("data", {})
            config_export |= {config_group: group_data}
        if save_file is not None:
            file_path = Path(save_file)
            if file_path.exists():
                self.logger.warning(f"Overwriting the existing file {save_file} with the exported configuration")

            with open(save_file, "w+", encoding="utf-8") as file:
                conf_string = json.dumps(config_export, ensure_ascii=False, indent=4)
                file.write(conf_string)

        return config_export

    @override
    def locate(self) -> None:
        ws_type = "SET"
        ws_topic = "system/locate"
        ws_data = {"locate": True}

        self.logger.debug(f"Locating device {self.host}")
        ws_api.send_request(self, ws_type, ws_topic, ws_data)

    @override
    def system_reset(self) -> None:
        ws_type = "SET"
        ws_topic = "system/reset"
        ws_data = {"reset": True}

        # The read refreshes a connection that dropped since the last request, which would swallow the reset
        _ = self.get_uptime()
        # The keep-alive would log in again while the device restarts
        if self._ka_thread:
            self._ka_thread.cancel()
            self._ka_thread.join()
        self.logger.debug(f"Restarting device {self.host} through system/reset")
        # Before the request: a device that drops the connection without replying is back when the request returns
        requested = perf_counter()
        _ = ws_api.send_request(self, ws_type, ws_topic, ws_data)
        # The device restarts on its own, this connection ends with it
        ws_api.close_connection(self.ws, graceful=False)
        self.ws = None
        self._log_in_after_restart(requested, SYSTEM_RESET_TIMEOUT, "from its restart", "system/reset")

    @override
    def _keep_alive(self) -> None:
        """Schedules the next keep-alive in 120 s and pings the device, unless a request holds the connection."""
        self.logger.debug(f"Sending keep-alive to device {self.host}")
        self._ka_thread = threading.Timer(120, self._keep_alive)
        self._ka_thread.daemon = True
        self._ka_thread.start()
        # Never waits for the connection: a login cancels this thread and waits for it while it holds the connection,
        # and a request in flight keeps the session open anyway
        if not self._ws_lock.acquire(blocking=False):
            self.logger.debug(f"Device {self.host} is in a request, no keep-alive needed")
            return
        try:
            self.ping()
        finally:
            self._ws_lock.release()
