"""
ESP540Device, the device class for firmware 5.4.x and newer 5.x.
"""

import atexit
import sys
from collections import deque

if sys.version_info >= (3, 12):
    from typing import Any, override
else:
    from typing import Any

    from typing_extensions import override

import logging
import threading
from time import perf_counter, sleep

from .. import NetioManager
from ..constants import (
    DEFAULT_KEEP_ALIVE_QUEUE_LEN,
    DEFAULT_REQUEST_QUEUE_LEN,
    EVENT_QUEUE_LEN,
    NBUS_DISCOVER_CALL,
    NBUS_DISCOVER_CALL_LIMIT,
    NBUS_DISCOVER_INTERVAL,
    NBUS_DISCOVER_SAVE,
    NBUS_DISCOVER_SEARCH,
    NBUS_DISCOVER_TIMEOUT,
    NBUS_GROUP_INTERVAL,
    NBUS_GROUP_SETTLE,
    NBUS_HWDETECT_WAIT,
    OUTPUT_GROUP_COUNT,
    OUTPUT_POWER_UP_INTERVAL_MIN,
    OUTPUT_RESET_DELAY_MIN,
    SCHEDULE_ID_MAX,
    NbusRole,
    OutputAction,
    OutputPowerUpState,
)
from ..deprecation import positional_deprecated
from ..exceptions import (
    CommunicationError,
    DeviceError,
    ElementNotFound,
    FeatureNotSupported,
    InvalidParameterValueError,
    InvalidSocketIndex,
    ProtocolNotEnabled,
)
from ..experimental import experimental
from ..latency import LatencyStats
from . import ws_api
from .esp_500_device import _check_enabled, _check_milliseconds, _choice_value, _value_or_current
from .esp_530_device import ESP530Device
from .ws_transport import Connection


def _plain_sn(device_sn: str) -> str:
    """Returns a serial number without separators and in lower case, to compare two spellings of one."""
    return device_sn.replace(":", "").replace("-", "").lower()


class ESP540Device(ESP530Device):
    """
    Controls a device with firmware 5.4.x or a newer 5.x.

    Since 5.4.0 the device has output groups and, on a device made with NBUS, NBUS, both experimental in PyNetioConf,
    and `outputs.get_states()` reads outputs/state. An NBUS master lists its clients' outputs and inputs after its own,
    and the output and input methods take their ids too.
    """

    # NBUS and the output groups came with 5.4.0
    _export_groups: tuple[str, ...] = (*ESP530Device._export_groups, "nbus", "outGroups")

    @override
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
        Creates the device object for a device with firmware 5.4.x or a newer 5.x.

        NetioManager.init_device() normally creates it: it detects the firmware version, opens and authenticates the
        WebSocket connection, and passes that connection state in through kwargs. The init doesn't call
        ESP500Device's, and ESP500Device and ESP520Device have copies of it: a change goes into all three.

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
                newer, requests use GET instead of SUBSCRIBE. Default (5, 4, 0).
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
        self.version = kwargs.get("device_version", (5, 4, 0))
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
        # The ids outputs/list and inputs/list gave last, None before the first read and after a change of the NBUS
        # line: an NBUS master lists its clients' outputs and inputs after its own
        self._listed_outputs: frozenset[int] | None = None
        self._listed_inputs: frozenset[int] | None = None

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

    @override
    def get_output_states(self) -> list[tuple[int, bool]]:
        # outputs/state came with firmware 5.4.0, older 5.x firmware has the states only in outputs/measure
        ws_type = "SUBSCRIBE"
        ws_topic = "outputs/state"

        self.logger.debug(f"Fetching output states from device {self.host}")
        items = ws_api.send_request(self, ws_type, ws_topic)["data"]["items"]
        return [(int(item["id"]), item["state"] == "on") for item in items]

    @override
    def get_outputs_list(self) -> list[dict[str, Any]]:
        items = super().get_outputs_list()
        self._listed_outputs = frozenset(int(item["id"]) for item in items)
        return items

    @override
    def get_outputs_data(self) -> list[dict[str, Any]]:
        ws_type = "SUBSCRIBE"
        ws_topic = "outputs/measure"

        self.logger.debug(f"Fetching outputs measurement data from device {self.host}")
        data: Any = ws_api.send_request(self, ws_type, ws_topic)["data"]
        # 5.4.x answers with the list itself
        items: list[dict[str, Any]] = data if isinstance(data, list) else data["items"]
        missing = {int(item["id"]) for item in self.get_outputs_list()} - {int(item["id"]) for item in items}
        if missing:
            raise CommunicationError(f"Device {self.host} sent no measurements of the outputs {sorted(missing)}")
        return items

    @override
    def get_input_list(self) -> dict[str, Any]:
        response = super().get_input_list()
        self._listed_inputs = frozenset(int(item["id"]) for item in response["items"])
        return response

    def _forget_listed(self) -> None:
        """Forgets the listed output and input ids after a change of the NBUS line, which renumbers the clients'."""
        self._listed_outputs = None
        self._listed_inputs = None

    @override
    def _check_socket_index(self, socket_index: int) -> None:
        """Raises InvalidSocketIndex unless socket_index is one of the device's outputs, an NBUS client's included."""
        # output_count is the device's own outputs; an NBUS master lists its clients' outputs after them
        if socket_index > self.output_count:
            # The list is read once, and again for an id that isn't in it, not before every request. An output that
            # went since is refused by the device
            listed = self._listed_outputs
            if listed is None or socket_index not in listed:
                listed = frozenset(int(item["id"]) for item in self.get_outputs_list())
            if socket_index not in listed:
                raise InvalidSocketIndex(
                    f"You tried to access output {socket_index}, the device {self.host} has the outputs "
                    f"{sorted(listed)}."
                )
            return
        super()._check_socket_index(socket_index)

    @override
    def set_outputs_unified(self, state: bool) -> None:
        _check_enabled(state, "state")
        self.logger.debug(f"Setting all outputs unified to {state} on device {self.host}")
        for output in [int(item["id"]) for item in self.get_outputs_list()]:
            self.set_output(output, state)

    @override
    def get_input_data(self, input_id: int) -> dict[str, Any]:
        self.logger.debug(f"Fetching input {input_id} data from device {self.host}")
        # Looked up by id: an NBUS master lists its clients' inputs after its own
        items: list[dict[str, Any]] = self.get_input_list()["items"]
        for item in items:
            if int(item["id"]) == input_id:
                return item
        raise InvalidSocketIndex(
            f"You tried to access input {input_id}, the device {self.host} has the inputs "
            f"{[int(item['id']) for item in items]}."
        )

    @override
    def _check_input_index(self, input_id: int) -> None:
        """Raises InvalidSocketIndex unless input_id is one of the device's inputs, an NBUS client's included."""
        # input_count is the device's own inputs; an NBUS master lists its clients' inputs after them
        if input_id > self.input_count:
            # Read once and again for an id that isn't in it, like the outputs
            listed = self._listed_inputs
            if listed is None or input_id not in listed:
                listed = frozenset(int(item["id"]) for item in self.get_input_list()["items"])
            if input_id not in listed:
                raise InvalidSocketIndex(
                    f"You tried to access input {input_id}, the device {self.host} has the inputs {sorted(listed)}."
                )
            return
        super()._check_input_index(input_id)

    @override
    def _set_output_config(
        self,
        output_id: int,
        default_state: str | None = None,
        *,
        is_schedule_active: bool | None = None,
        output_name: str | None = None,
        power_up_interval: int | None = None,
        reset_delay: int | None = None,
        schedule_id: int | None = None,
        group_id: int | None = None,
    ) -> None:
        """Sends the output's config with its group id, the fields not given as the device has them."""
        # 5.4.0 has groupId in the output config. A SET without it keeps the group; it goes back as read all the same
        ws_type = "SET"
        ws_topic = f"outputs/id/{output_id}/config"

        self.logger.debug(f"Setting output {output_id} config on device {self.host}")
        current = self._require_config(self.get_output_data(output_id), f"output {output_id}")
        ws_data = {
            "default": _value_or_current(default_state, current, "default"),
            "isScheduleActive": _value_or_current(is_schedule_active, current, "isScheduleActive"),
            "name": _value_or_current(output_name, current, "name"),
            "powerUpInterval": _value_or_current(power_up_interval, current, "powerUpInterval"),
            "resetDelay": _value_or_current(reset_delay, current, "resetDelay"),
            "scheduleId": _value_or_current(schedule_id, current, "scheduleId"),
            "groupId": _value_or_current(group_id, current, "groupId"),
        }
        _ = ws_api.send_request(self, ws_type, ws_topic, ws_data)

    def _check_group_index(self, group_id: int, minimum: int = 1) -> None:
        """
        Raises InvalidParameterValueError unless group_id is a whole number from minimum to OUTPUT_GROUP_COUNT: the
        device stores any groupId.
        """
        if isinstance(group_id, bool) or not isinstance(group_id, int) or not minimum <= group_id <= OUTPUT_GROUP_COUNT:
            raise InvalidParameterValueError(
                f"The group id has to be a whole number from {minimum} to {OUTPUT_GROUP_COUNT}, not {group_id!r}"
            )

    @override
    @experimental("output groups", "5.4.0")
    def get_output_groups(self) -> list[dict[str, Any]]:
        ws_type = "SUBSCRIBE"
        ws_topic = "groups/list"

        self.logger.debug(f"Fetching the output groups on device {self.host}")
        return ws_api.send_request(self, ws_type, ws_topic)["data"]["items"]

    @override
    @experimental("output groups", "5.4.0")
    def get_output_group(self, group_id: int) -> dict[str, Any]:
        self._check_group_index(group_id)
        ws_type = "SUBSCRIBE"
        ws_topic = f"groups/id/{group_id}/config"

        self.logger.debug(f"Fetching output group {group_id} on device {self.host}")
        response = ws_api.send_request(self, ws_type, ws_topic)
        return self._require_config(response.get("data", {}), f"output group {group_id}")

    @override
    @experimental("output groups", "5.4.0")
    def set_output_group(
        self,
        group_id: int,
        name: str | None = None,
        power_up_state: OutputPowerUpState | None = None,
        reset_delay: int | None = None,
        outputs: dict[int, int] | None = None,
    ) -> None:
        self._check_group_index(group_id)
        if name is not None and not isinstance(name, str):
            raise InvalidParameterValueError(f"The group name has to be a string, not {name!r}")
        state = _choice_value(OutputPowerUpState, power_up_state, "power-up state")
        if reset_delay is not None:
            _check_milliseconds(reset_delay, OUTPUT_RESET_DELAY_MIN, "reset delay")
        members: list[dict[str, int]] = []
        if outputs is not None:
            if not isinstance(outputs, dict):
                raise InvalidParameterValueError(
                    f"The outputs have to be a dict of output id to power-up interval, not {outputs!r}"
                )
            for output_id, interval in outputs.items():
                if isinstance(output_id, bool) or not isinstance(output_id, int):
                    raise InvalidParameterValueError(f"An output id has to be a whole number, not {output_id!r}")
                self._check_socket_index(output_id)
                _check_milliseconds(interval, OUTPUT_POWER_UP_INTERVAL_MIN, f"power-up interval of output {output_id}")
                members.append({"id": output_id, "powerUpInterval": interval})
        self.logger.debug(f"Setting output group {group_id} on device {self.host}")
        self._set_group_config(group_id, name=name, power_up_state=state, reset_delay=reset_delay, members=members)

    def _set_group_config(
        self,
        group_id: int,
        name: str | None = None,
        power_up_state: str | None = None,
        reset_delay: int | None = None,
        members: list[dict[str, int]] | None = None,
        schedule_id: int | None = None,
        *,
        is_schedule_active: bool | None = None,
    ) -> None:
        """Sends the group's config, the fields not given as the device has them."""
        ws_type = "SET"
        ws_topic = f"groups/id/{group_id}/config"

        self.logger.debug(f"Setting output group {group_id} config on device {self.host}")
        current = self.get_output_group(group_id)
        # An empty list keeps the members: the list only puts outputs in
        ws_data = {
            "name": _value_or_current(name, current, "name"),
            "powerUpState": _value_or_current(power_up_state, current, "powerUpState"),
            "resetDelay": _value_or_current(reset_delay, current, "resetDelay"),
            "isScheduleActive": _value_or_current(is_schedule_active, current, "isScheduleActive"),
            "scheduleId": _value_or_current(schedule_id, current, "scheduleId"),
            "outputs": members if members is not None else [],
        }
        _ = ws_api.send_request(self, ws_type, ws_topic, ws_data)

    @override
    @experimental("output groups", "5.4.0")
    def set_output_group_id(self, output_id: int, group_id: int) -> None:
        self._check_group_index(group_id, minimum=0)
        self._check_socket_index(output_id)
        self.logger.debug(f"Setting the group of output {output_id} to {group_id} on device {self.host}")
        self._set_output_config(output_id, group_id=group_id)

    @override
    @experimental("output groups", "5.4.0")
    def set_output_group_action(self, group_id: int, action: OutputAction) -> None:
        try:
            request = OutputAction(action)
        except ValueError:
            raise InvalidParameterValueError(
                f"Unknown output action {action!r}, the possible ones are {[a.value for a in OutputAction]}"
            ) from None
        if request is OutputAction.TOGGLE:
            raise InvalidParameterValueError("An output group takes on, off, son and soff, not toggle")
        self._check_group_index(group_id)
        ws_type = "SET"
        ws_topic = f"groups/id/{group_id}/ctrl"
        ws_data = {"request": request.value}

        self.logger.debug(f"Setting output group {group_id} to {request.name} on device {self.host}")
        _ = ws_api.send_request(self, ws_type, ws_topic, ws_data)

    @override
    @experimental("output groups", "5.4.0")
    def switch_output_group(self, group_id: int, state: bool) -> None:
        _check_enabled(state, "state")
        self.logger.debug(f"Switching output group {group_id} {'on' if state else 'off'} on device {self.host}")
        self.set_output_group_action(group_id, OutputAction.ON if state else OutputAction.OFF)

    @override
    @experimental("output groups", "5.4.0")
    @positional_deprecated("enabled")
    def set_output_group_schedule(self, group_id: int, schedule_id: int, *, enabled: bool | None = None) -> None:
        self._check_group_index(group_id)
        if isinstance(schedule_id, bool) or not isinstance(schedule_id, int) or not 0 <= schedule_id <= SCHEDULE_ID_MAX:
            raise InvalidParameterValueError(
                f"The schedule id has to be a whole number from 0 to {SCHEDULE_ID_MAX}, not {schedule_id!r}"
            )
        if enabled is not None:
            _check_enabled(enabled)
        self.logger.debug(
            f"Setting output group {group_id} schedule to schedule ID {schedule_id} (active={enabled}) on {self.host}"
        )
        self._set_group_config(group_id, schedule_id=schedule_id, is_schedule_active=enabled)

    @override
    @experimental("output groups", "5.4.0")
    @positional_deprecated("enabled")
    def set_output_group_schedule_by_name(
        self, group_id: int, schedule_name: str, *, enabled: bool | None = None
    ) -> None:
        self._check_group_index(group_id)
        if enabled is not None:
            _check_enabled(enabled)
        self.logger.debug(f"Setting output group {group_id} schedule to '{schedule_name}' on {self.host}")
        self.set_output_group_schedule(group_id, self.get_schedule_id(schedule_name), enabled=enabled)

    @override
    @experimental("NBUS", "5.4.0")
    def has_nbus(self) -> bool:
        self.logger.debug(f"Checking for NBUS on device {self.host}")
        try:
            self.get_nbus_settings()
        except FeatureNotSupported:
            return False
        # As the web interface decides: NBUS only once a hardware detection has found the line
        return self.get_system_info()["nbusSupport"] is True

    @override
    @experimental("NBUS", "5.4.0")
    def detect_nbus_hardware(self) -> bool | None:
        ws_type = "SET"
        ws_topic = "nbus/hwdetect"

        self.logger.debug(f"Detecting the NBUS hardware on device {self.host}")
        _ = ws_api.send_request(self, ws_type, ws_topic)
        # The device answers at once and stores the result a few seconds later, only when it changed
        sleep(NBUS_HWDETECT_WAIT)
        return self.get_system_info()["nbusSupport"]

    def _require_nbus_hardware(self) -> None:
        """
        Raises FeatureNotSupported unless the device's last NBUS hardware detection found the line: otherwise the device
        answers an enable of NBUS OK and sets it back to disabled.
        """
        support = self.get_system_info()["nbusSupport"]
        if support is True:
            return
        if support is None:
            reason = "no hardware detection has answered yet"
        else:
            reason = "its last hardware detection didn't find the line"
        raise FeatureNotSupported(
            f"Device {self.host} can't enable NBUS: {reason}. nbus.detect_hardware() asks for a detection."
        )

    @override
    @experimental("NBUS", "5.4.0")
    def get_nbus_settings(self) -> dict[str, Any]:
        ws_type = "SUBSCRIBE"
        ws_topic = "nbus/config"

        self.logger.debug(f"Fetching the NBUS settings on device {self.host}")
        settings: dict[str, Any] = ws_api.send_request(self, ws_type, ws_topic)["data"]
        if not settings:
            # Only a device with an NBUS configuration has NBUS, the others read {} and ignore a SET
            raise FeatureNotSupported(f"Device {self.host} has no NBUS.")
        return settings

    @override
    @experimental("NBUS", "5.4.0")
    @positional_deprecated("enabled", "role")
    def set_nbus_settings(self, *, enabled: bool | None = None, role: NbusRole | None = None) -> None:
        if enabled is not None and not isinstance(enabled, bool):
            raise InvalidParameterValueError(f"enabled has to be True or False, not {enabled!r}")
        # The firmware takes any role, and acts as a slave on all but master
        nbus_role = _choice_value(NbusRole, role, "NBUS role")
        ws_type = "SET"
        ws_topic = "nbus/config"

        self.logger.debug(f"Setting the NBUS settings on device {self.host}")
        current = self.get_nbus_settings()
        if enabled is True:
            self._require_nbus_hardware()
        # A SET with enabled restarts the device's NBUS, which applies the role. maxOutputCount goes back as read
        ws_data = {
            "enabled": _value_or_current(enabled, current, "enabled"),
            "nbusRole": _value_or_current(nbus_role, current, "nbusRole"),
            "maxOutputCount": current["maxOutputCount"],
        }
        _ = ws_api.send_request(self, ws_type, ws_topic, ws_data)
        self._forget_listed()

    @override
    @experimental("NBUS", "5.4.0")
    def discover_nbus_devices(self, timeout: float = NBUS_DISCOVER_TIMEOUT) -> list[dict[str, Any]]:
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or timeout < 0:
            raise InvalidParameterValueError(f"The timeout has to be a number of seconds, not {timeout!r}")
        settings = self.get_nbus_settings()
        if not settings["enabled"] or settings["nbusRole"] != NbusRole.MASTER:
            raise ProtocolNotEnabled(
                f"NBUS isn't enabled as master on device {self.host} ({settings['nbusRole']}, enabled "
                f"{settings['enabled']}), only an enabled master discovers"
            )
        ws_type = "SET"
        ws_topic = "nbus/discover"

        self.logger.debug(f"Discovering the NBUS devices on device {self.host}")
        _ = ws_api.send_request(self, ws_type, ws_topic)
        # The reply comes at once and nothing marks the end of the call or of the search. The devices found get their
        # outputs when they report, and the device saves the line once every Online one has
        start = perf_counter()
        sleep(min(NBUS_DISCOVER_CALL, timeout))
        self._wait_past_nbus_call(start, timeout)
        while True:
            # Forgotten at every round, so a list read while the search ran doesn't stay
            self._forget_listed()
            devices = self.get_nbus_devices()
            waiting = [
                device["deviceSN"]
                for device in devices
                # The device's own row isn't one the search found. A device listed after a boot with NBUS disabled has
                # no outputs field
                if not self._is_own_sn(str(device["deviceSN"]))
                and device["status"] == "Online"
                and not ("outputs" in device and device["outputs"])
            ]
            if not waiting:
                sleep(NBUS_DISCOVER_SAVE)
                self._forget_listed()
                return self.get_nbus_devices()
            if perf_counter() - start >= timeout:
                self.logger.warning(
                    f"The NBUS devices {waiting} found by device {self.host} didn't report their outputs within "
                    f"{timeout} s"
                )
                return devices
            sleep(NBUS_DISCOVER_INTERVAL)

    def _wait_past_nbus_call(self, start: float, timeout: float) -> None:
        """
        Reads the device list while it has a client Offline, which may be one the discover's call took off the line,
        until NBUS_DISCOVER_CALL_LIMIT after start, then waits NBUS_DISCOVER_SEARCH after the last read that found one;
        all of it within timeout after start.
        """
        limit = min(NBUS_DISCOVER_CALL_LIMIT, timeout)
        last_offline: float | None = None
        while perf_counter() - start < limit:
            self._forget_listed()
            if not self._offline_nbus_clients():
                break
            last_offline = perf_counter()
            sleep(NBUS_DISCOVER_INTERVAL)
        if last_offline is None:
            return
        search_end = min(last_offline + NBUS_DISCOVER_SEARCH, start + timeout)
        sleep(max(0.0, search_end - perf_counter()))

    def _offline_nbus_clients(self) -> list[str]:
        """Returns the deviceSNs of the clients the device lists Offline."""
        return [
            str(device["deviceSN"])
            for device in self.get_nbus_devices()
            if not self._is_own_sn(str(device["deviceSN"])) and device["status"] == "Offline"
        ]

    @override
    @experimental("NBUS", "5.4.0")
    def get_nbus_devices(self) -> list[dict[str, Any]]:
        ws_type = "SUBSCRIBE"
        ws_topic = "nbus/devices"

        self.logger.debug(f"Fetching the NBUS devices on device {self.host}")
        data: dict[str, Any] = ws_api.send_request(self, ws_type, ws_topic)["data"]
        # A device without NBUS answers {}
        return data["items"] if data else []

    def _is_own_sn(self, device_sn: str) -> bool:
        """Returns whether device_sn is the device's own serial number, which a master lists itself with."""
        return _plain_sn(device_sn) == _plain_sn(self.sn_number)

    def _nbus_device_sn(self, device_sn: str, listed: list[str]) -> str:
        """
        Returns the deviceSN in listed that device_sn names, in any case and with or without separators. Raises
        InvalidParameterValueError for a device_sn that isn't a string and ElementNotFound for one not in listed: the
        firmware answers OK to an unlisted one.
        """
        if not isinstance(device_sn, str):
            raise InvalidParameterValueError(f"The NBUS device has to be given by its deviceSN, not {device_sn!r}")
        plain = _plain_sn(device_sn)
        for listed_sn in listed:
            if _plain_sn(listed_sn) == plain:
                return listed_sn
        raise ElementNotFound(f"Device {self.host} doesn't list the NBUS device {device_sn}, only {listed}")

    def _nbus_client_sn(self, device_sn: str, listed: list[str], own_refusal: str) -> str:
        """
        Returns the deviceSN in listed of the client that device_sn names. Raises as _nbus_device_sn() does, and
        InvalidParameterValueError with own_refusal for the device's own serial number: the device isn't its own client.
        """
        listed_sn = self._nbus_device_sn(device_sn, listed)
        if self._is_own_sn(listed_sn):
            raise InvalidParameterValueError(f"{device_sn} is device {self.host} itself, {own_refusal}")
        return listed_sn

    def _listed_nbus_devices(self) -> list[str]:
        """Returns the deviceSNs the device lists: on a master its own, then its clients' in line order."""
        return [str(device["deviceSN"]) for device in self.get_nbus_devices()]

    @override
    @experimental("NBUS", "5.4.0")
    def delete_nbus_device(self, device_sn: str) -> None:
        own_refusal = "which stays in its own list: nbus.delete_device() takes a client"
        ws_type = "SET"
        ws_topic = "nbus/devices/delete"
        ws_data = {"deviceSN": self._nbus_client_sn(device_sn, self._listed_nbus_devices(), own_refusal)}

        self.logger.debug(f"Deleting the NBUS device {device_sn} on device {self.host}")
        _ = ws_api.send_request(self, ws_type, ws_topic, ws_data)
        self._forget_listed()

    @override
    @experimental("NBUS", "5.4.0")
    def locate_nbus_device(self, device_sn: str) -> None:
        own_refusal = "which system.locate() locates: nbus.locate_device() takes a client"
        ws_type = "SET"
        ws_topic = "nbus/devices/locate"
        ws_data = {"deviceSN": self._nbus_client_sn(device_sn, self._listed_nbus_devices(), own_refusal)}

        self.logger.debug(f"Locating the NBUS device {device_sn} on device {self.host}")
        _ = ws_api.send_request(self, ws_type, ws_topic, ws_data)

    @override
    @experimental("NBUS", "5.4.0")
    def set_nbus_device_order(self, device_sns: list[str]) -> None:
        if not isinstance(device_sns, list):
            raise InvalidParameterValueError(f"The order has to be a list of deviceSNs, not {device_sns!r}")
        own_refusal = "which stays first: nbus.set_device_order() takes the clients"
        listed = self._listed_nbus_devices()
        clients = [listed_sn for listed_sn in listed if not self._is_own_sn(listed_sn)]
        order = [self._nbus_client_sn(device_sn, listed, own_refusal) for device_sn in device_sns]
        if sorted(order) != sorted(clients):
            raise InvalidParameterValueError(
                f"The order has to name each NBUS client once, {clients}, not {device_sns}"
            )
        ws_type = "SET"
        ws_topic = "nbus/devices/order"
        # Every client with its 0-based place among the clients, as the web interface sends it
        ws_data = {"items": [{"deviceSN": device_sn, "order": place} for place, device_sn in enumerate(order)]}

        self.logger.debug(f"Setting the NBUS device order to {order} on device {self.host}")
        _ = ws_api.send_request(self, ws_type, ws_topic, ws_data)
        self._forget_listed()

    @override
    @experimental("NBUS", "5.4.0")
    def set_nbus_device_group(self, device_sn: str, group_id: int) -> None:
        self._check_group_index(group_id, minimum=0)
        device_sn = self._nbus_device_sn(device_sn, self._listed_nbus_devices())
        ws_type = "SET"
        ws_topic = "nbus/devices/setgroup"
        ws_data = {"id": group_id, "mac": device_sn}

        self.logger.debug(f"Putting the NBUS device {device_sn} into output group {group_id} on device {self.host}")
        _ = ws_api.send_request(self, ws_type, ws_topic, ws_data)
        # The device answers OK to a request it ignores, so the outputs' groups are read back; they can follow a moment
        # after the answer
        other = self._nbus_outputs_not_in_group(device_sn, group_id)
        deadline = perf_counter() + NBUS_GROUP_SETTLE
        while other and perf_counter() < deadline:
            sleep(NBUS_GROUP_INTERVAL)
            other = self._nbus_outputs_not_in_group(device_sn, group_id)
        if other:
            raise DeviceError(
                self.host,
                ws_type,
                ws_topic,
                "ConfigNotApplied",
                f"the outputs of {device_sn} are in the groups {other}, not in {group_id}",
            )

    def _nbus_outputs_not_in_group(self, device_sn: str, group_id: int) -> dict[int, int]:
        """The outputs of the listed NBUS device that aren't in the group, each with the group it is in."""
        # The mapping names no device for the device's own outputs
        mapped_sn = None if self._is_own_sn(device_sn) else device_sn
        outputs = [int(item["id"]) for item in self.get_nbus_mapping() if item["deviceSN"] == mapped_sn]
        groups = {int(item["id"]): int(item["groupId"]) for item in self.get_outputs_list()}
        return {output: groups[output] for output in outputs if groups[output] != group_id}

    @override
    @experimental("NBUS", "5.4.0")
    def get_nbus_mapping(self) -> list[dict[str, Any]]:
        ws_type = "SUBSCRIBE"
        ws_topic = "nbus/mapping"

        self.logger.debug(f"Fetching the NBUS output mapping on device {self.host}")
        data: dict[str, Any] = ws_api.send_request(self, ws_type, ws_topic)["data"]
        # A device without NBUS answers {}
        return data["outputs"] if data else []
