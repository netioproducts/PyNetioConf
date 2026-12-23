"""
ESPDevice, the base of the device classes for firmware 2.x to 4.x (and the deprecated 5.0.x class), over the device's
HTTP JSON API.
"""

import atexit
import io
import json
import logging
import os
import sys
import threading
from http import HTTPStatus
from time import sleep

if sys.version_info >= (3, 12):
    from typing import Any, override
else:
    from typing import Any

    from typing_extensions import override
from xml.etree import ElementTree as ET

import requests

from ..constants import (
    NBUS_DISCOVER_TIMEOUT,
    NbusRole,
    NetworkMode,
    OutputAction,
    OutputPowerUpState,
    ProtocolId,
    PushProtocol,
    SnmpAuthProtocol,
    SnmpPrivProtocol,
    SnmpSecurityLevel,
    TemperatureUnit,
)
from ..deprecation import positional_deprecated
from ..exceptions import (
    CommunicationError,
    ElementNotFound,
    FeatureNotSupported,
    InvalidParameterValueError,
    InvalidSocketIndex,
    ProtocolNotEnabled,
)
from ..netio_device import NETIODevice
from ..NetioManager import NetioManager
from . import esp_api
from .firmware_version import parse_version


class ESPDevice(NETIODevice):
    """
    Controls a device over its HTTP JSON API, as the base of the device classes for firmware 2.x to 4.x (and the
    deprecated 5.0.x class).
    """

    def __init__(
        self,
        host: str,
        username: str,
        password: str,
        sn_number: str,
        hostname: str,
        *,
        keep_alive: bool,
        netio_manager: NetioManager | None,
        use_https: bool = False,
        port: int | None = None,
    ) -> None:
        super().__init__(
            host,
            username,
            password,
            sn_number,
            hostname,
            keep_alive=keep_alive,
            netio_manager=netio_manager,
            use_https=use_https,
            port=port,
        )
        self.logger = logging.getLogger(__name__)
        self.session_id = self.login(username, password)
        self.supported_features = self.get_features()
        self.output_count: int = self.supported_features["outputCount"]
        self.user_permissions = self.get_current_user()["privileges"]
        # The version as the device reports it, such as "4.0.5"; version stays (0, 0, 0) without a major.minor.patch
        self.fw_version = self.get_version()
        reported = parse_version(self.fw_version)
        if reported is not None:
            self.version = reported
        if keep_alive:
            self._ka_thread = threading.Timer(120, self._keep_alive)
            self._ka_thread.daemon = True
            self._ka_thread.start()
        atexit.register(self._cleanup)

    # region Session

    @positional_deprecated("logout")
    def login(self, username: str, password: str, *, logout: bool = False) -> str:
        if logout:
            self.logger.debug("Logging out of the current session.")
            self.logout()

        response = esp_api.send_request(self, "login", {"username": username, "password": password}, timeout=10)
        if "data" in response.json():
            self.session_id = response.json()["data"]["sessionId"]
            self.logger.debug(f"Logged in to device {self.host} with session ID {self.session_id}")
        else:
            raise CommunicationError("Cannot log in to the device")
        # change_password and later logins use the credentials of the last login
        user_changed = username != self.username
        self.username = username
        self.password = password
        if user_changed:
            self.user_permissions = self.get_current_user()["privileges"]
        return self.session_id

    def logout(self) -> None:
        if self.session_id == "":
            self.logger.debug(f"Device {self.host} is not logged in, ignoring logout request.")
            return
        esp_api.send_request(self, "logout", {})
        self.session_id = ""
        self.logger.debug(f"Logged out of device {self.host}")

    def ping(self) -> bool:
        response = esp_api.send_request(self, "ping", {})
        status = "OK" if response.status_code == HTTPStatus.OK else response.json()
        self.logger.debug(f"Pinging device {self.host}, response: {status}")
        if response.status_code == HTTPStatus.OK:
            return True
        return False

    def _keep_alive(self) -> None:
        """Schedules the next keep-alive in 120 s and pings the device."""
        self.logger.debug(f"Sending keep-alive to device {self.host}")
        self._ka_thread = threading.Timer(120, self._keep_alive)
        self._ka_thread.daemon = True
        self._ka_thread.start()
        self.ping()

    # endregion

    # region Device Information

    def get_version(self) -> str:
        response = esp_api.send_request(self, "getVersion", {}).json()["data"]["version"]
        response = response.split(" ")[0]
        self.logger.debug(f"Received device version: {response}")
        return response

    def get_version_detailed(self) -> str:
        response = esp_api.send_request(self, "getVersion").json()["data"]
        self.logger.debug(f"Received device version information: {response}")
        return response

    def get_features(self) -> dict[str, Any]:
        response = esp_api.send_request(self, "getFeatures").json()["data"]
        self.logger.debug(f"Received device supported features: {response}")
        return response

    # endregion

    # region Outputs
    # region Output Control

    def get_output_state(self, output_id: int) -> bool:
        self._check_socket_index(output_id)
        return self.get_output_states()[output_id - 1][1]

    def set_output(self, output_id: int, state: bool) -> None:
        if not isinstance(state, bool):
            raise InvalidParameterValueError(f"state has to be a bool, not {state!r}")
        if "can_control_outputs" not in self.user_permissions:
            raise PermissionError("You don't have permission to control outputs on this device.")
        self._check_socket_index(output_id)
        esp_api.send_request(self, "setOutputState", {"output": output_id, "value": state})
        self.logger.debug(f"Setting output {output_id} on device {self.host} to {state}.")

    def set_outputs_unified(self, state: bool) -> None:
        for output in range(1, self.output_count + 1):
            self.set_output(output, state)
            sleep(0.1)

    def rename_output(self, output_id: int, output_name: str) -> None:
        if "can_alter_outputs" not in self.user_permissions:
            raise PermissionError("You don't have permission to alter outputs on this device.")
        self._check_socket_index(output_id)
        response = esp_api.send_request(self, "getOutputDetailList")
        json_data = response.json()["data"][output_id - 1]
        interrupt_delay = json_data["interruptDelay"]
        default = json_data["default"]
        pui = json_data["powerUpInterval"]
        request_data = {
            "id": output_id,
            "name": output_name,
            "resetDelay": interrupt_delay,
            "default": default,
            "powerUpInterval": pui,
        }
        self.logger.debug(f"Renaming output {output_id} to {output_name} on device {self.host}")
        esp_api.send_request(self, "setOutputBase", request_data)

    def reset_output(self, output_id: int) -> None:
        if "can_control_outputs" not in self.user_permissions:
            raise PermissionError("You don't have permission to control outputs on this device.")
        self._check_socket_index(output_id)
        esp_api.send_request(self, "resetOutputState", {"output": output_id})
        self.logger.debug(f"Resetting output {output_id} on device {self.host}.")

    def set_output_action(self, output_id: int, action: OutputAction) -> None:
        try:
            request = OutputAction(action)
        except ValueError:
            raise InvalidParameterValueError(
                f"Unknown output action {action!r}, the possible ones are {[a.value for a in OutputAction]}"
            ) from None
        self.logger.debug(f"Setting output {output_id} to {request.name} on device {self.host}")
        # Goes through the requests these firmware versions already have
        if request in (OutputAction.ON, OutputAction.OFF):
            self.set_output(output_id, request is OutputAction.ON)
        elif request is OutputAction.SHORT_OFF:
            self.reset_output(output_id)
        else:
            raise NotImplementedError(f"{request.name} is not implemented for legacy ESP devices")

    def short_on_output(self, output_id: int) -> None:
        raise NotImplementedError("short_on_output is not implemented for legacy ESP devices")

    def toggle_output(self, output_id: int) -> None:
        raise NotImplementedError("toggle_output is not implemented for legacy ESP devices")

    def set_output_reset_delay(self, output_id: int, reset_delay: int) -> None:
        raise NotImplementedError("set_output_reset_delay is not implemented for legacy ESP devices")

    def set_output_power_up_state(self, output_id: int, state: OutputPowerUpState) -> None:
        raise NotImplementedError("set_output_power_up_state is not implemented for legacy ESP devices")

    def set_output_power_up_interval(self, output_id: int, power_up_interval: int) -> None:
        raise NotImplementedError("set_output_power_up_interval is not implemented for legacy ESP devices")

    @positional_deprecated("enabled")
    def set_output_schedule(self, output_id: int, schedule_id: int, *, enabled: bool | None = None) -> None:
        if enabled is None:
            enabled = True
        if "can_control_outputs" not in self.user_permissions:
            raise PermissionError("You don't have permission to control outputs on this device.")
        self._check_socket_index(output_id)
        request_data = {
            "id": output_id,
            "scheduleId": f"{schedule_id}",
            "enable": enabled,
        }
        esp_api.send_request(self, "setOutputSchedule", request_data)
        self.logger.debug(f"Setting schedule {schedule_id} on output {output_id}, netio_device: {self.host}.")

    def get_output_schedule(self, output_id: int) -> dict[str, Any]:
        output_data = self.get_output_data(output_id)
        schedule = output_data["schedule"]
        return schedule

    def get_output_schedule_id(self, output_id: int) -> int:
        output_schedule = self.get_output_schedule(output_id)
        return output_schedule["id"]

    def set_output_schedule_state(self, output_id: int, schedule_enabled: bool) -> None:
        self.logger.debug(
            f"Setting schedule state {schedule_enabled} on output {output_id} to {schedule_enabled}, "
            f"device {self.host}."
        )
        current_output_schedule = self.get_output_schedule_id(output_id)
        self.set_output_schedule(current_output_schedule, current_output_schedule, enabled=schedule_enabled)

    @positional_deprecated("enabled")
    def set_output_schedule_by_name(self, output_id: int, schedule_name: str, *, enabled: bool | None = None) -> None:
        schedule_id = self.get_schedule_id(schedule_name)
        self.set_output_schedule(output_id, schedule_id, enabled=enabled)

    # endregion

    # region Output Information

    def get_output_data(self, output_id: int) -> dict[str, Any]:
        self._check_socket_index(output_id)
        output_info = self.get_outputs_data()[output_id - 1]
        return output_info

    def get_outputs_data(self) -> list[dict[str, Any]]:
        output_data = esp_api.send_request(self, "getOutputDetailList").json()["data"]
        self.logger.debug(f"Received output list from device {self.host}: {output_data}")
        return output_data

    def get_output_states(self) -> list[tuple[int, bool]]:
        outputs = self.get_outputs_data()
        value_list = [(output["outputId"], output["on"]) for output in outputs]
        self.logger.debug(f"Received output states from device {self.host}: {value_list}")
        return value_list

    # endregion

    # endregion

    # region Device Configuration
    # region Network

    def get_wifi_settings(self) -> dict[str, Any]:
        if self.supported_features["wifi"] == "no":
            raise FeatureNotSupported("Wi-Fi is not supported on this device.")
        response = esp_api.send_request(self, "getWifiSettings")
        self.logger.debug(f"Wi-Fi settings on {self.host}: {response.json()['data']}")
        return response.json()["data"]

    def set_wifi_settings(self, ssid: str, password: str) -> None:
        if self.supported_features["wifi"] == "no":
            raise FeatureNotSupported("Wi-Fi is not supported on this device.")
        request_data = {"ssid": ssid, "password": password}
        response = esp_api.send_request(self, "setWifiSettings", request_data)
        if response.status_code == HTTPStatus.OK:
            self.logger.debug(f"Device {self.host} accepted the Wi-Fi settings for {ssid}")
        else:
            self.logger.warning(
                f"Device {self.host} answered the Wi-Fi settings for {ssid} with HTTP status {response.status_code}"
            )

    def set_wifi_static_address(
        self,
        address: str | None = None,
        net_mask: str | None = None,
        gateway: str | None = None,
        dns_server: str | None = None,
        hostname: str | None = None,
    ) -> None:
        self._require_arguments(
            "set_wifi_static_address",
            address=address,
            net_mask=net_mask,
            gateway=gateway,
            dns_server=dns_server,
            hostname=hostname,
        )
        if self.supported_features["wifi"] == "no":
            raise FeatureNotSupported("Wi-Fi is not supported on this device.")
        mac_address = str(self.get_wifi_settings()["mac"])
        request_data = {
            "networkMode": "manual",
            "mac": mac_address,
            "status": "Connected",
            "ipAddress": address,
            "netMask": net_mask,
            "gateway": gateway,
            "dnsServer": dns_server,
            "hostname": hostname,
        }
        response = esp_api.send_request(self, "setNetworkWifi", request_data)
        self.logger.debug(f"Setting static address on device {self.host} to {address}, full info: {request_data}")
        if response.status_code == HTTPStatus.OK:
            self.logger.debug(f"Successfully set static address on device {self.host}")
        else:
            self.logger.debug(f"Unable to set static address on device {self.host}")

    # endregion

    def import_config(self, file: str | os.PathLike[str] | io.BufferedIOBase | io.TextIOBase, **kwargs: Any) -> None:
        if isinstance(file, (str, os.PathLike)):
            with open(file, "rb") as config_file:
                return self.import_config(config_file, **kwargs)
        if "can_alter_settings" not in self.user_permissions:
            raise PermissionError("You don't have permission to alter settings on this device.")
        if self._ka_thread:
            self._ka_thread.cancel()
            self._ka_thread.join()
        data = json.load(file)
        encoded_data = json.dumps(data, ensure_ascii=False).encode("utf-8")
        esp_api.send_file(self, "/upload/config", encoded_data)
        self.logger.info(
            f"Imported configuration from {getattr(file, 'name', 'in-memory file')}, device {self.host} is "
            "restarting..."
        )
        sleep(kwargs.get("sleep_time", 15))
        username = kwargs.get("username", self.username)
        password = kwargs.get("password", self.password)

        if kwargs.get("login", True):
            self.login(username, password)
            if self._ka_thread:
                self._keep_alive()

    def export_config(self, save_file: str | None = None) -> dict[str, Any]:
        response = esp_api.get_file(self, "/files/config.json")
        self.logger.debug(f"Exported configuration from device {self.host}, response: {response.json()}")
        if save_file is not None:
            with open(save_file, "w") as f:
                f.write(response.text)
            self.logger.debug(f"Saved configuration to {save_file}")
        return response.json()

    def update_firmware(self, file: str | os.PathLike[str] | io.BufferedIOBase) -> NETIODevice:
        if isinstance(file, (str, os.PathLike)):
            with open(file, "rb") as firmware_file:
                return self.update_firmware(firmware_file)
        if "can_alter_settings" not in self.user_permissions:
            raise PermissionError("You don't have permission to alter settings on this device.")
        if self._ka_thread:
            self._ka_thread.cancel()
            self._ka_thread.join()

        pre_reconnect_wait = 20
        if self.supported_features["wifi"] == "yes":
            wifi_settings = self.get_wifi_settings()
            if wifi_settings["mode"] == "client" and wifi_settings["client"]["status"] == "Connected":
                pre_reconnect_wait = 50

        if esp_api.check_connectivity(self) > (pre_reconnect_wait / 10.0):
            pre_reconnect_wait = pre_reconnect_wait * 2

        _ = esp_api.send_request(self, "prepFwUpgrade")
        _ = esp_api.send_file(self, "/upload/firmware", file)
        try:
            _ = esp_api.send_request(self, "startUpgrade", close=True)
        except CommunicationError:
            self.logger.warning(
                f"Device {self.host} couldn't verify firmware update process beginning, this should be harmless if "
                "the device connects, waiting for connection."
            )

        self.logger.debug(
            f"Uploaded firmware {getattr(file, 'name', 'in-memory file')}, device {self.host} might be unresponsive "
            "for a while."
        )
        sleep(pre_reconnect_wait)

        device_response_time = esp_api.check_connectivity(self)
        retry_limit = 3 if device_response_time == -1 else 0
        for _ in range(0, retry_limit):
            device_response_time = esp_api.check_connectivity(self)

        if device_response_time == -1:
            raise CommunicationError("Device couldn't establish connection after firmware update.")
        if not isinstance(self.netio_manager, NetioManager):
            raise CommunicationError(
                f"Couldn't get the updated device instance for {self.host}, the device has no NetioManager to create it"
            )
        updated_instance = self.netio_manager.update_device(self)
        # The restart ended this object's session, the new one has its own
        self.session_id = ""

        return updated_instance

    def get_system_info(self) -> dict[str, Any]:
        action = "getSystemInfo"
        self.logger.debug(f"Getting system info for device {self.host}")
        response = esp_api.send_request(self, action)
        return response.json()["data"]

    def get_uptime(self) -> int:
        system_info = self.get_system_info()
        self.logger.debug(f"Uptime for device {self.host}")
        return system_info["uptime"]

    def reset_power_consumption_counters(self) -> None:
        action = "resetOutputConsumption"
        self.logger.debug(f"Resetting power consumption counters for device {self.host}")
        esp_api.send_request(self, action)

    def reset_output_consumption_counter(self, output_id: int) -> None:
        raise NotImplementedError("reset_output_consumption_counter is not implemented for legacy ESP devices")

    def reset_global_consumption_counter(self) -> None:
        raise NotImplementedError(
            "reset_global_consumption_counter is only available for devices 5.x.x and up, please update your device."
        )

    @positional_deprecated("periodic_restart", "restart_period", "syslog_enable", "syslog_server", "syslog_port")
    def set_system_settings(
        self,
        device_name: str | None = None,
        port: int | None = None,
        *,
        periodic_restart: bool | None = None,
        restart_period: int | None = None,
        syslog_enable: bool | None = None,
        syslog_server: str | None = None,
        syslog_port: int | None = None,
    ) -> None:
        if syslog_enable is not None or syslog_server is not None or syslog_port is not None:
            raise NotImplementedError("Syslog settings are not implemented for firmware older than 5.1.0")
        device_system_info = esp_api.send_request(self, "getSystemInfo")
        info_json_data = device_system_info.json()["data"]
        device_name = device_name if device_name is not None else info_json_data["deviceName"]
        port = port if port is not None else info_json_data["port"]
        pr_enable = periodic_restart if periodic_restart is not None else info_json_data["periodicRestart"]["enable"]
        pr_period = restart_period if restart_period is not None else info_json_data["periodicRestart"]["period"]
        request_data = {
            "deviceName": device_name,
            "port": port,
            "periodicRestart": {"enable": pr_enable, "period": pr_period},
        }
        self.logger.debug(f"Setting system settings on device {device_name}, host {self.host} to {request_data}")
        esp_api.send_request(self, "setSystemConfig", request_data)

    def get_system_settings(self) -> dict[str, Any]:
        # The legacy API shows no syslog settings, so only the fields set_system_settings() changes are here.
        self.logger.debug(f"Fetching system settings on device {self.host}")
        info_json_data = esp_api.send_request(self, "getSystemInfo").json()["data"]
        return {
            "deviceName": info_json_data["deviceName"],
            "port": info_json_data["port"],
            "periodicRestart": info_json_data["periodicRestart"],
        }

    def rename_device(self, device_name: str) -> None:
        response = esp_api.send_request(self, "getSystemInfo")
        json_data = response.json()["data"]
        port = json_data["port"]
        pr_enable = json_data["periodicRestart"]["enable"]
        pr_period = json_data["periodicRestart"]["period"]
        request_data = {
            "deviceName": device_name,
            "port": port,
            "periodicRestart": {"enable": pr_enable, "period": pr_period},
        }
        self.logger.debug(f"Renaming device to {device_name} on url {self.host}")
        esp_api.send_request(self, "setSystemConfig", request_data)

    @positional_deprecated("enable", "restart_period")
    def set_periodic_restart(self, *, enable: bool | None = None, restart_period: int | None = None) -> None:
        self.set_system_settings(periodic_restart=enable, restart_period=restart_period)

    def locate(self) -> None:
        self.logger.debug(f"Blinking LED on device {self.host}")
        esp_api.send_request(self, "locate")

    # endregion

    # region User Management

    def get_current_user(self) -> dict[str, Any]:
        response = esp_api.send_request(self, "getCurrentUser")
        self.logger.debug(f"Received current user information: {response.json()['data']} from device {self.host}")
        return response.json()["data"]

    def get_user_privileges(self, username: str) -> list[str]:
        device_users = self.get_users()
        self.logger.debug(f"Checking for user privileges of user {username} on device {self.host}")
        if username in device_users:
            return device_users[username]["permissions"]
        self.logger.info(f"Couldn't find the specified user {username} in the user list.")
        raise ElementNotFound

    def get_users(self) -> dict[str, Any]:
        action = "getUserList"
        self.logger.debug(f"Fetching users list on device {self.host}")
        users = esp_api.send_request(self, action).json()["data"]
        return {user["username"]: user for user in users}

    def change_password(self, new_password: str) -> None:
        self.change_user_password(self.username, self.password, new_password)

    def change_user_password(
        self,
        username: str,
        old_password: str,
        new_password: str,
    ) -> None:
        current_user = esp_api.send_request(self, "getCurrentUser").json()
        if "can_alter_users" not in current_user["data"]["privileges"]:
            raise PermissionError("You don't have permission to manage users on this device.")
        request_data = {
            "username": username,
            "password": {"old": old_password, "new": new_password},
        }
        self.logger.debug(f"Changing password of user {username} on device {self.host}")
        esp_api.send_request(self, "setUser", request_data)
        if username == current_user["data"]["username"]:
            self.password = new_password

    def create_user(self, username: str, password: str, privileges: list[str] | None = None) -> None:
        if "can_alter_users" not in self.user_permissions:
            raise PermissionError("You don't have permission to manage users on this device.")
        possible_privileges = (
            "can_login",
            "can_alter_users",
            "can_alter_settings",
            "can_use_tunnels",
            "can_browse_logs",
            "can_alter_outputs",
            "can_control_outputs",
            "can_view_settings",
            "can_alter_rules",
        )
        if privileges is None:
            privileges = ["can_login"]
        for privilege in privileges:
            if privilege not in possible_privileges:
                raise ValueError(f"List of privileges contains an invalid value: {privileges}")
        action = "addUser"
        request_data = {
            "username": username,
            "password": password,
            "permissions": privileges,
        }
        self.logger.debug(f"Creating user {username} on device {self.host}")
        esp_api.send_request(self, action, request_data)

    def remove_user(self, username: str) -> None:
        request_data = {"username": username}
        action = "deleteUser"
        self.logger.debug(f"Removing user {username} on device {self.host}")
        esp_api.send_request(self, action, request_data)

    def set_user_privileges(self, username: str, privileges: list[str]) -> None:
        raise NotImplementedError("set_user_privileges is not implemented for legacy ESP devices")

    def set_user_privilege(self, username: str, privilege: str, state: bool) -> None:
        raise NotImplementedError("set_user_privilege is not implemented for legacy ESP devices")

    # endregion

    # region Protocols

    def get_active_protocols(self) -> list[int]:
        response = esp_api.send_request(self, "getActiveProtocols")
        self.logger.debug(f"Received active protocols: {response.json()['data']['protocols']} from device {self.host}")
        return response.json()["data"]["protocols"]

    def get_supported_protocols(self) -> list[int]:
        response = esp_api.send_request(self, "getSupportedProtocols")
        protocols = response.json()["data"]["protocols"]
        self.logger.debug(f"Received supported protocols: {protocols} from device {self.host}")
        return protocols

    # region NETIO Cloud

    def set_cloud_state(self, state: bool) -> None:
        string_state = "true" if state else "false"

        response = esp_api.send_request(self, "setProtocol", {"id": 111, "action": "set", "enable": string_state})
        self.logger.debug(f"Setting cloud state of device {self.host} to {state}, response: {response.json()}")

    def get_cloud_state(self) -> dict[str, Any]:
        response = esp_api.send_request(self, "getProtocol", {"id": 111, "action": "get"})
        self.logger.debug(f"Received cloud state: {response.json()['data']} from device {self.host}")
        return response.json()

    def set_on_premise(self, url: str) -> None:
        response = esp_api.send_request(self, "setProtocol", {"id": 111, "action": "setOnPremis", "server": url})
        self.logger.debug(f"Setting on-premise server of device {self.host} to {url}, response: {response.json()}")

    def register_to_cloud(self, token: str) -> None:
        response = esp_api.send_request(self, "setProtocol", {"id": 111, "action": "register", "token": token})
        self.logger.debug(f"Registering device {self.host} to cloud using token {token}, response: {response.json()}")

    def remove_from_cloud(self) -> None:
        raise NotImplementedError(
            "remove_from_cloud is only available for devices 5.x.x and up, please update your device."
        )

    # endregion

    # region URLAPI

    def get_urlapi_state(self) -> dict[str, Any]:
        raise NotImplementedError(
            "get_urlapi_state is only available for devices 5.x.x and up, please update your device."
        )

    @positional_deprecated("write_enable", "write_password")
    def set_urlapi_state(
        self,
        protocol_enabled: bool | None = None,
        *,
        write_enable: bool | None = None,
        write_password: str | None = None,
    ) -> None:
        self._require_arguments(
            "set_urlapi_state",
            protocol_enabled=protocol_enabled,
            write_enable=write_enable,
            write_password=write_password,
        )
        json_data = {
            "enable": protocol_enabled,
            "write": {"enable": write_enable, "password": write_password},
            "id": 105,
        }
        response = esp_api.send_request(self, "setProtocol", data=json_data)
        self.logger.debug(
            f"Setting URL API state on device {self.host} to {protocol_enabled}, response: {response.json()}"
        )

    # endregion

    # region Modbus

    def get_modbus_state(self) -> dict[str, Any]:
        response = esp_api.send_request(self, "getProtocol", {"id": 107, "action": "getStatus"})
        self.logger.debug(f"Received Modbus M2M state: {response.json()['data']} from device {self.host}")
        return response.json()["data"]

    @positional_deprecated("ip_filter_enabled", "ip_from", "ip_to")
    def set_modbus_state(
        self,
        protocol_enabled: bool | None = None,
        port: int | None = None,
        *,
        ip_filter_enabled: bool | None = None,
        ip_from: str | None = None,
        ip_to: str | None = None,
    ) -> None:
        self._require_arguments("set_modbus_state", protocol_enabled=protocol_enabled)
        port = 502 if port is None else port
        ip_filter_enabled = False if ip_filter_enabled is None else ip_filter_enabled
        ip_from = "" if ip_from is None else ip_from
        ip_to = "" if ip_to is None else ip_to
        modbus_data = self.get_modbus_state()
        json_data: dict[str, Any] = {"enable": protocol_enabled, "port": port, "id": 107}
        if ip_filter_enabled:
            if ip_from == "":
                ip_from = modbus_data["ipFilter"]["ipFrom"]
            if ip_to == "":
                ip_to = modbus_data["ipFilter"]["ipTo"]
            json_data["ipFilter"] = {
                "enable": ip_filter_enabled,
                "ipFrom": ip_from,
                "ipTo": ip_to,
            }
        else:
            json_data["ipFilter"] = {"enable": ip_filter_enabled}
        response = esp_api.send_request(self, "setProtocol", data=json_data)
        self.logger.debug(
            f"Setting Modbus M2M state on device {self.host} to {protocol_enabled}, response: {response.json()}"
        )

    # endregion

    # region JSON

    def get_json_api_state(self) -> dict[str, Any]:
        response = esp_api.send_request(self, "getProtocol", {"id": 104, "action": "getStatus"})
        self.logger.debug(f"Received JSON API state: {response.json()['data']} from device {self.host}")
        return response.json()["data"]

    @positional_deprecated("read_enable", "write_enable", "read_auth", "write_auth")
    def set_json_api_state(
        self,
        protocol_enabled: bool | None = None,
        *,
        read_enable: bool | None = None,
        write_enable: bool | None = None,
        read_auth: tuple[str, str] | None = None,
        write_auth: tuple[str, str] | None = None,
    ) -> None:
        self._require_arguments("set_json_api_state", protocol_enabled=protocol_enabled)
        current_config = self.get_json_api_state()

        if read_enable is None:
            read_enable = current_config["read"]["enable"]
        if write_enable is None:
            write_enable = current_config["write"]["enable"]
        if read_auth is None:
            read_auth = (
                current_config["read"]["username"],
                current_config["read"]["password"],
            )
        if write_auth is None:
            write_auth = (
                current_config["write"]["username"],
                current_config["write"]["password"],
            )

        request_data = {
            "enable": protocol_enabled,
            "read": {
                "enable": read_enable,
                "username": read_auth[0],
                "password": read_auth[1],
            },
            "write": {
                "enable": write_enable,
                "username": write_auth[0],
                "password": write_auth[1],
            },
            "id": ProtocolId.JSON.value,
        }

        response = esp_api.send_request(self, "setProtocol", request_data)
        self.logger.debug(
            f"Setting JSON API state on device {self.host} to {protocol_enabled}, full info: {request_data}"
        )
        if response.status_code == HTTPStatus.OK:
            ap = self.get_active_protocols()
            if (protocol_enabled and ProtocolId.JSON in ap) or (not protocol_enabled and ProtocolId.JSON not in ap):
                self.logger.debug(f"Successfully set JSON API state on device {self.host}")
            else:
                self.logger.debug(f"Unable to set JSON API state on device {self.host}")

    def get_json(self, json_auth: tuple[str, str]) -> dict[str, Any]:
        if ProtocolId.JSON not in self.get_active_protocols():
            raise ProtocolNotEnabled("JSON API is not enabled on the device.")
        try:
            url = "http://" + esp_api.authority(self.host, self.port) + "/netio.json"
            response = requests.get(url, auth=json_auth, timeout=10)
            if response.status_code == HTTPStatus.OK:
                self.logger.debug(f"Received JSON information from device {self.host}: {response.json()}")
                return response.json()
            raise requests.ConnectionError
        except (requests.ConnectionError, requests.ReadTimeout) as e:
            self.logger.error(f"Couldn't read netio.json from device {self.host}")
            raise e

    # endregion

    def get_telnet_api_state(self) -> dict[str, Any]:
        action = "getProtocol"
        response = esp_api.send_request(self, action, {"id": 106, "action": "getStatus"})
        self.logger.debug(f"Received telnet API state: {response.json()['data']} from device {self.host}")
        return response.json()["data"]

    @positional_deprecated("read_enabled", "read_auth", "write_enabled", "write_auth")
    def set_telnet_api_state(
        self,
        protocol_enabled: bool | None = None,
        port: int | None = None,
        *,
        read_enabled: bool | None = None,
        read_auth: tuple[str, str] | None = None,
        write_enabled: bool | None = None,
        write_auth: tuple[str, str] | None = None,
    ) -> None:
        self._require_arguments("set_telnet_api_state", protocol_enabled=protocol_enabled)
        action = "setProtocol"
        current_state = self.get_telnet_api_state()
        request_data = {
            "enable": protocol_enabled,
            "port": port if port else current_state["port"],
            "read": {
                "enable": read_enabled if read_enabled else current_state["read"]["enable"],
                "username": read_auth[0] if read_auth else current_state["read"]["username"],
                "password": read_auth[1] if read_auth else current_state["read"]["password"],
            },
            "write": {
                "enable": write_enabled if write_enabled else current_state["write"]["enable"],
                "username": write_auth[0] if write_auth else current_state["write"]["username"],
                "password": write_auth[1] if write_auth else current_state["write"]["password"],
            },
            "id": ProtocolId.TELNET.value,
        }
        self.logger.debug(f"Setting telnet API state on device {self.host} to new settings: {request_data}")
        response = esp_api.send_request(self, action, request_data)
        if response.status_code == HTTPStatus.OK:
            ap = self.get_active_protocols()
            if (protocol_enabled and ProtocolId.TELNET in ap) or (not protocol_enabled and ProtocolId.TELNET not in ap):
                self.logger.debug(f"Successfully set new telnet state on device {self.host}")
            else:
                self.logger.debug(f"Unable to set telnet state on device {self.host}, check debug log.")

    def get_netio_push_api_state(self) -> dict[str, Any]:
        action = "getProtocol"
        response = esp_api.send_request(self, action, {"id": 109, "action": "getStatus"})
        self.logger.debug(f"Received Netio Push API state: {response.json()['data']} from device {self.host}")
        return response.json()["data"]

    def set_netio_push_api_state(
        self,
        protocol_enabled: bool | None = None,
        url: str | None = None,
        push_protocol: PushProtocol | str | None = None,
        delta: int | None = None,
        period: int | None = None,
    ) -> None:
        self._require_arguments("set_netio_push_api_state", protocol_enabled=protocol_enabled)
        action = "setProtocol"
        current_state = self.get_netio_push_api_state()
        request_data = {
            "enable": protocol_enabled,
            "url": url if url else current_state["url"],
            "pushProtocol": push_protocol if push_protocol else current_state["pushProtocol"],
            "delta": delta if delta else current_state["delta"],
            "period": period if period else current_state["period"],
            "value": "current",
            "id": ProtocolId.PUSH.value,
        }
        self.logger.debug(f"Setting Netio Push API state on device {self.host} to settings: {request_data}")
        response = esp_api.send_request(self, action, request_data)
        if response.status_code == HTTPStatus.OK:
            ap = self.get_active_protocols()
            if (protocol_enabled and ProtocolId.PUSH in ap) or (not protocol_enabled and ProtocolId.PUSH not in ap):
                self.logger.debug(f"Successfully set new Netio Push API state on device {self.host}")
            else:
                self.logger.debug(f"Unable to set the Netio Push API state on device {self.host}, check debug log.")

    def netio_push_api_push_now(self) -> None:
        action = "pushNow"
        ap = self.get_active_protocols()
        if ProtocolId.PUSH not in ap:
            self.logger.info(f"Tried to push on device with Push protocol disabled: {self.host}")
            raise ProtocolNotEnabled(f"Netio Push API is not enabled on the device. Current protocols: {ap}")
        self.logger.debug(f"Pushing Netio Push API now on device {self.host}")
        esp_api.send_request(self, action)

    def get_snmp_api_state(self) -> dict[str, Any]:
        action = "getProtocol"
        response = esp_api.send_request(self, action, {"id": 110, "action": "getStatus"})
        self.logger.debug(f"Received SNMP API state: {response.json()['data']} from device {self.host}")
        return response.json()["data"]

    def _set_snmp_api_state(
        self,
        protocol_enabled: bool,
        version: str,
        location: str | None = None,
        community_read: str | None = None,
        community_write: str | None = None,
        security_name: str | None = None,
        security_level: str | None = None,
        auth_protocol: str | None = None,
        auth_key: str | None = None,
        priv_protocol: str | None = None,
        priv_key: str | None = None,
    ) -> None:
        """
        Sends the SNMP settings of version "v1,2c" or "v3"; a setting not given, or given empty, keeps the device's
        value. v3 sends one user with access rw, built from the first of the device's snmpV3Users. Raises
        InvalidParameterValueError for another version.
        """
        action = "setProtocol"
        current_state = self.get_snmp_api_state()
        if version == "v1,2c":
            request_data = {
                "enable": protocol_enabled,
                "id": 110,
                "version": "v1-2",
                "location": location if location else current_state["location"],
                "communityRead": community_read if community_read else current_state["communityRead"],
                "communityWrite": community_write if community_write else current_state["communityWrite"],
            }
            _ = esp_api.send_request(self, action, request_data)
        elif version == "v3":
            request_data = {
                "enable": protocol_enabled,
                "id": 110,
                "version": "v3",
                "location": location if location else current_state["location"],
                "communityRead": community_read if community_read else current_state["communityRead"],
                "communityWrite": community_write if community_write else current_state["communityWrite"],
            }
            security_level = security_level if security_level else current_state["snmpV3Users"][0]["securityLevel"]
            user_object = {
                "username": security_name if security_name else current_state["snmpV3Users"][0]["username"],
                "accessLevel": "rw",
                "securityLevel": security_level,
            }
            if security_level == "authNoPriv" or security_level == "authPriv":
                print(current_state["snmpV3Users"])
                user_object["authAlgo"] = (
                    auth_protocol if auth_protocol else current_state["snmpV3Users"][0]["authAlgo"]
                )
                user_object["authKey"] = auth_key if auth_key else current_state["snmpV3Users"][0]["authKey"]
            if security_level == "authPriv":
                user_object["encryptAlgo"] = (
                    priv_protocol if priv_protocol else current_state["snmpV3Users"][0]["encryptAlgo"]
                )
                user_object["encryptKey"] = priv_key if priv_key else current_state["snmpV3Users"][0]["encryptKey"]
            request_data["snmpV3Users"] = [user_object]
            _ = esp_api.send_request(self, action, request_data)
        else:
            raise InvalidParameterValueError

    def set_snmp_v1_2_api_state(
        self,
        protocol_enabled: bool | None = None,
        location: str | None = None,
        community_read: str | None = None,
        community_write: str | None = None,
    ) -> None:
        self._require_arguments("set_snmp_v1_2_api_state", protocol_enabled=protocol_enabled)
        # Only narrows the type, _require_arguments() above raised if it is None
        assert protocol_enabled is not None
        self.logger.debug(f"Setting SNMP v1,2c API state on device {self.host}")
        if not protocol_enabled:
            self.logger.debug("The protocol is being disabled, the device will restart.")
        self._set_snmp_api_state(protocol_enabled, "v1,2c", location, community_read, community_write)

    def set_snmp_v3_api_state(
        self,
        protocol_enabled: bool | None = None,
        location: str | None = None,
        security_name: str | None = None,
        security_level: SnmpSecurityLevel | str | None = None,
        auth_protocol: SnmpAuthProtocol | str | None = None,
        auth_key: str | None = None,
        priv_protocol: SnmpPrivProtocol | str | None = None,
        priv_key: str | None = None,
    ) -> None:
        self._require_arguments("set_snmp_v3_api_state", protocol_enabled=protocol_enabled)
        # Only narrows the type, _require_arguments() above raised if it is None
        assert protocol_enabled is not None
        self.logger.debug(f"Setting SNMP v3 API state on device {self.host}")
        if not protocol_enabled:
            self.logger.debug("The protocol is being disabled, the device will restart.")
        self._set_snmp_api_state(
            protocol_enabled,
            "v3",
            location,
            None,
            None,
            security_name,
            security_level,
            auth_protocol,
            auth_key,
            priv_protocol,
            priv_key,
        )

    # region XML

    def get_xml_api_state(self) -> dict[str, Any]:
        raise NotImplementedError(
            "get_xml_api_state is only available for devices 5.x.x and up, please update your device."
        )

    @positional_deprecated("read_enable", "write_enable", "read_auth", "write_auth")
    def set_xml_api_state(
        self,
        protocol_enabled: bool | None = None,
        *,
        read_enable: bool | None = None,
        write_enable: bool | None = None,
        read_auth: tuple[str, str] | None = None,
        write_auth: tuple[str, str] | None = None,
    ) -> None:
        self._require_arguments(
            "set_xml_api_state",
            protocol_enabled=protocol_enabled,
            read_enable=read_enable,
            write_enable=write_enable,
            read_auth=read_auth,
            write_auth=write_auth,
        )
        # Only narrows the types, _require_arguments() above raised if either is None
        assert read_auth is not None and write_auth is not None
        request_data = {
            "enable": protocol_enabled,
            "read": {
                "enable": read_enable,
                "username": read_auth[0],
                "password": read_auth[1],
            },
            "write": {
                "enable": write_enable,
                "username": write_auth[0],
                "password": write_auth[1],
            },
            "id": ProtocolId.XML.value,
        }

        response = esp_api.send_request(self, "setProtocol", request_data)
        self.logger.debug(
            f"Setting XML API state on device {self.host} to {protocol_enabled}, full info: {request_data}"
        )
        if response.status_code == HTTPStatus.OK:
            ap = self.get_active_protocols()
            if ProtocolId.XML in ap:
                self.logger.debug(f"Successfully set XML API state on device {self.host}")
            else:
                self.logger.debug(f"Unable to set XML API state on device {self.host}")

    def get_xml(self, xml_auth: tuple[str, str]) -> ET.Element:
        if ProtocolId.XML not in self.get_active_protocols():
            raise ProtocolNotEnabled("XML API is not enabled on the device.")
        try:
            url = "http://" + esp_api.authority(self.host, self.port) + "/netio.xml"
            response = requests.get(url, auth=xml_auth, timeout=10)
            if response.status_code == HTTPStatus.OK:
                self.logger.debug(f"Received XML information from device {self.host}: {response.content}")
                return ET.fromstring(response.content)
            self.logger.error(f"Device {self.host} answered netio.xml with HTTP status {response.status_code}")
            raise CommunicationError(f"Return code: {response.status_code}")
        except requests.ConnectionError as e:
            raise e

    # endregion

    # endregion

    def get_rules(self) -> list[dict[str, Any]]:
        action = "getRules"
        self.logger.debug(f"Getting a rule list from device {self.host}")
        response = esp_api.send_request(self, action, {})
        rule_list = response.json()["data"]
        return rule_list

    def get_enabled_rules(self) -> list[dict[str, Any]]:
        rule_list = self.get_rules()
        enabled_rules = []
        self.logger.debug(f"Filtering for enabled rules from device {self.host}")
        for rule in rule_list:
            if rule["enabled"]:
                enabled_rules.append(rule)
        return enabled_rules

    def get_disabled_rules(self) -> list[dict[str, Any]]:
        rule_list = self.get_rules()
        disabled_rules = []
        self.logger.debug(f"Filtering for disabled rules from device {self.host}")
        for rule in rule_list:
            if not rule["enabled"]:
                disabled_rules.append(rule)
        return disabled_rules

    def get_rule_by_name(self, rule_name: str) -> dict[str, Any]:
        rule_list = self.get_rules()
        self.logger.debug(f"Filtering for rule {rule_name} from device {self.host}")
        for rule in rule_list:
            if rule["name"] == rule_name:
                return rule
        self.logger.info(f"Unable to find rule {rule_name} on device {self.host}")
        raise ElementNotFound

    @positional_deprecated("enable", flag_first=True)
    def create_rule(self, name: str, config: dict[str, Any], *, enable: bool) -> None:
        raise NotImplementedError("create_rule is only available for devices 5.x.x and up, please update your device.")

    @positional_deprecated("enabled", "config")
    def set_rule(self, name: str, *, enabled: bool | None = None, config: dict[str, Any] | None = None) -> None:
        raise NotImplementedError("set_rule is only available for devices 5.x.x and up, please update your device.")

    def delete_rule_by_name(self, name: str) -> None:
        raise NotImplementedError(
            "delete_rule_by_name is only available for devices 5.x.x and up, please update your device."
        )

    def get_watchdogs(self) -> list[dict[str, Any]]:
        action = "getWatchdogs"
        self.logger.debug(f"Getting a watchdog list from device {self.host}")
        response = esp_api.send_request(self, action, {})
        watchdog_list = response.json()["data"]
        return watchdog_list

    def get_enabled_watchdogs(self) -> list[dict[str, Any]]:
        watchdogs = self.get_watchdogs()
        enabled_watchdogs = []
        self.logger.debug(f"Filtering for enabled watchdogs from device {self.host}")
        for watchdog in watchdogs:
            if watchdog["enabled"]:
                enabled_watchdogs.append(watchdog)
        return enabled_watchdogs

    def get_disabled_watchdogs(self) -> list[dict[str, Any]]:
        watchdogs = self.get_watchdogs()
        disabled_watchdogs = []
        self.logger.debug(f"Filtering for disabled watchdogs from device {self.host}")
        for watchdog in watchdogs:
            if not watchdog["enabled"]:
                disabled_watchdogs.append(watchdog)
        return disabled_watchdogs

    def get_watchdog_by_name(self, watchdog_name: str) -> dict[str, Any]:
        watchdogs = self.get_watchdogs()
        self.logger.debug(f"Filtering for watchdog {watchdog_name} on device {self.host}")
        for watchdog in watchdogs:
            if watchdog["name"] == watchdog_name:
                return watchdog
        self.logger.info(f"Unable to find watchdog {watchdog_name} on device {self.host}")
        raise ElementNotFound

    def get_schedules(self) -> list[dict[str, Any]]:
        action = "getScheduleList"
        self.logger.debug(f"Getting a schedule list from device {self.host}")
        response = esp_api.send_request(self, action, {})
        schedule_list = response.json()["data"]
        return schedule_list

    def get_schedule_by_name(self, schedule_name: str) -> dict[str, Any]:
        schedules = self.get_schedules()
        self.logger.debug(f"Filtering for schedule {schedule_name} on device {self.host}")
        for schedule in schedules:
            if schedule["name"] == schedule_name:
                return schedule
        self.logger.info(f"Unable to find schedule {schedule_name} on device {self.host}")
        raise ElementNotFound

    def get_schedule_id(self, schedule_name: str) -> int:
        schedule = self.get_schedule_by_name(schedule_name)
        return schedule["id"]

    def get_schedule_names(self) -> list[str]:
        schedules = self.get_schedules()
        schedule_names = []
        self.logger.debug(f"Filtering for schedule names on device {self.host}")
        for schedule in schedules:
            schedule_names.append(schedule["name"])
        return schedule_names

    def get_active_schedules(self) -> list[dict[str, Any]]:
        schedules = self.get_schedules()
        active_schedules = []
        self.logger.debug(f"Filtering for active schedules on device {self.host}")
        for schedule in schedules:
            if schedule["active"]:
                active_schedules.append(schedule)
        return active_schedules

    def create_schedule(self, name: str, intervals: list[dict[str, Any]]) -> None:
        raise NotImplementedError(
            "create_schedule is only available for devices 5.x.x and up, please update your device."
        )

    def set_schedule(self, name: str, intervals: list[dict[str, Any]]) -> None:
        raise NotImplementedError("set_schedule is only available for devices 5.x.x and up, please update your device.")

    def delete_schedule(self, schedule_id: int) -> None:
        action = "deleteSchedule"
        self.logger.debug(f"Deleting schedule {schedule_id} from device {self.host}")
        try:
            esp_api.send_request(self, action, {"id": schedule_id})
        except CommunicationError as e:
            if "Invalid parameter" in str(e):
                raise ElementNotFound
            raise

    def delete_schedule_by_name(self, schedule_name: str) -> None:
        schedule_id = self.get_schedule_id(schedule_name)
        self.delete_schedule(schedule_id)

    def get_system_log(self) -> list[dict[str, Any]]:
        action = "loadSystemLog"
        self.logger.debug(f"Getting system log from device {self.host}")
        response = esp_api.send_request(self, action, {})
        return response.json()["data"]

    def clear_system_log(self) -> None:
        action = "clearUserLog"
        self.logger.debug(f"Clearing system log from device {self.host}")
        _ = esp_api.send_request(self, action, {})

    @positional_deprecated("enable", flag_first=True)
    def create_watchdog(self, name: str, config: dict[str, Any], *, enable: bool) -> None:
        raise NotImplementedError(
            "create_watchdog is only available for devices 5.x.x and up, please update your device."
        )

    @positional_deprecated("enabled", "config")
    def set_watchdog(self, name: str, *, enabled: bool | None = None, config: dict[str, Any] | None = None) -> None:
        raise NotImplementedError("set_watchdog is only available for devices 5.x.x and up, please update your device.")

    def delete_watchdog_by_name(self, name: str) -> None:
        raise NotImplementedError(
            "delete_watchdog_by_name is only available for devices 5.x.x and up, please update your device."
        )

    def get_pabs(self) -> list[dict[str, Any]]:
        action = "getPABList"
        self.logger.debug(f"Getting PABs from device {self.host}")
        response = esp_api.send_request(self, action, {})
        pab_list = response.json()["data"]
        return pab_list

    def get_enabled_pabs(self) -> list[dict[str, Any]]:
        pab_list = self.get_pabs()
        enabled_pabs = []
        self.logger.debug(f"Filtering for enabled PABs from device {self.host}")
        for pab in pab_list:
            if pab["enabled"]:
                enabled_pabs.append(pab)
        return enabled_pabs

    def get_disabled_pabs(self) -> list[dict[str, Any]]:
        pab_list = self.get_pabs()
        disabled_pabs = []
        self.logger.debug(f"Filtering for disabled PABs from device {self.host}")
        for pab in pab_list:
            if not pab["enabled"]:
                disabled_pabs.append(pab)
        return disabled_pabs

    def get_pab_by_name(self, pab_name: str) -> dict[str, Any]:
        pabs = self.get_pabs()
        self.logger.debug(f"Filtering for PAB {pab_name} on device {self.host}")
        for pab in pabs:
            if pab["name"] == pab_name:
                return pab
        raise ElementNotFound

    @positional_deprecated("enable", flag_first=True)
    def create_pab(self, name: str, config: dict[str, Any], *, enable: bool) -> None:
        raise NotImplementedError("create_pab is only available for devices 5.x.x and up, please update your device.")

    @positional_deprecated("enabled", "config")
    def set_pab(self, name: str, *, enabled: bool | None = None, config: dict[str, Any] | None = None) -> None:
        raise NotImplementedError("set_pab is only available for devices 5.x.x and up, please update your device.")

    def delete_pab_by_name(self, pab_name: str) -> None:
        action = "deletePAB"
        request_data = {"name": pab_name}
        self.logger.debug(f"Deleting PAB {pab_name} from device {self.host}")
        esp_api.send_request(self, action, request_data)

    # region Private Functions
    def _check_socket_index(self, socket_index: int) -> None:
        """Raises InvalidSocketIndex unless socket_index is from 1 to output_count."""
        if socket_index < 1 or socket_index > self.output_count:
            raise InvalidSocketIndex(
                f"You tried to access output with id {socket_index}, the device supports <1;{self.output_count}>."
            )

    def _require_arguments(self, method_name: str, **arguments: Any) -> None:
        """Raises InvalidParameterValueError naming the arguments that are None."""
        # Firmware older than 5.1.0 can't keep these values from the device, so they stay required.
        missing = [name for name, value in arguments.items() if value is None]
        if missing:
            raise InvalidParameterValueError(
                f"{method_name} requires {', '.join(missing)} on firmware older than 5.1.0"
            )

    def _cleanup(self) -> None:
        """Stops the keep-alive thread and logs out, at exit."""
        try:
            if self._ka_thread:
                self._ka_thread.cancel()
                self._ka_thread.join()
                self.logger.debug("Disabled keep-alive thread.")
        except AttributeError:
            pass  # No keep-alive thread to stop
        self.logout()

    # endregion

    def get_mqttflex_state(self) -> dict[str, Any]:
        raise FeatureNotSupported("MQTT with certificates is only supported on firmware 5.0.0 and newer.")

    def set_mqttflex_state(self, state: bool | None = None, config: dict[str, Any] | None = None) -> None:
        raise FeatureNotSupported("MQTT with certificates is only supported on firmware 5.0.0 and newer.")

    def upload_mqtt_ca_certificate(self, ca: str) -> None:
        raise FeatureNotSupported("MQTT with certificates is only supported on firmware 5.0.0 and newer.")

    def upload_mqtt_client_certificate(self, cert: str) -> None:
        raise FeatureNotSupported("MQTT with certificates is only supported on firmware 5.0.0 and newer.")

    def upload_mqtt_client_key(self, key: str) -> None:
        raise FeatureNotSupported("MQTT with certificates is only supported on firmware 5.0.0 and newer.")

    def upload_https_certificate(self, certfile: str) -> None:
        raise FeatureNotSupported("HTTPS with certificates is only supported on firmware 5.0.0 and newer.")

    def upload_https_private_key(self, keyfile: str) -> None:
        raise FeatureNotSupported("HTTPS with certificates is only supported on firmware 5.0.0 and newer.")

    @override
    def get_version_revision(self) -> str:
        response = esp_api.send_request(self, "getVersion").json()["data"]["revision"]
        self.logger.debug(f"Received device version information: {response}")
        return response

    @override
    def get_input_list(self) -> dict[str, Any]:
        raise NotImplementedError(
            "Input commands are only available for devices 5.x.x and up, please update your device."
        )

    @override
    def get_input_data(self, input_id: int) -> dict[str, Any]:
        raise NotImplementedError(
            "Input commands are only available for devices 5.x.x and up, please update your device."
        )

    @override
    def rename_input(self, input_id: int, name: str) -> None:
        raise NotImplementedError(
            "Input commands are only available for devices 5.x.x and up, please update your device."
        )

    @override
    def set_input_temperature_unit(self, input_id: int, unit: TemperatureUnit) -> None:
        raise NotImplementedError(
            "Input commands are only available for devices 5.x.x and up, please update your device."
        )

    @override
    def get_system_datetime(self) -> dict[str, Any]:
        raise NotImplementedError(
            "get_system_datetime is only available for devices 5.x.x and up, please update your device."
        )

    @override
    @positional_deprecated("ntp_enabled", "ntp_server", "timezone", "time")
    def set_system_datetime(
        self,
        *,
        ntp_enabled: bool | None = None,
        ntp_server: str | None = None,
        timezone: str | None = None,
        time: int | None = None,
    ) -> None:
        raise NotImplementedError(
            "set_system_datetime is only available for devices 5.x.x and up, please update your device."
        )

    @override
    def system_reset(self) -> None:
        raise NotImplementedError("system_reset is only available for devices 5.x.x and up, please update your device.")

    @override
    def load_defaults(self) -> None:
        raise NotImplementedError(
            "load_defaults is only available for devices 5.x.x and up, please update your device."
        )

    @override
    def get_ethernet_settings(self) -> dict[str, Any]:
        raise NotImplementedError(
            "get_ethernet_settings is only available for devices 5.x.x and up, please update your device."
        )

    @override
    def set_ethernet_settings(
        self,
        network_mode: NetworkMode | str | None = None,
        ip: str | None = None,
        netmask: str | None = None,
        gateway: str | None = None,
        dns: str | None = None,
    ) -> None:
        raise NotImplementedError(
            "set_ethernet_settings is only available for devices 5.x.x and up, please update your device."
        )

    @override
    def get_ethernet_status(self) -> dict[str, Any]:
        raise NotImplementedError(
            "get_ethernet_status is only available for devices 5.x.x and up, please update your device."
        )

    @override
    def get_wifi_status(self) -> dict[str, Any]:
        raise NotImplementedError(
            "get_wifi_status is only available for devices 5.x.x and up, please update your device."
        )

    @override
    def get_server_settings(self) -> dict[str, Any]:
        raise NotImplementedError(
            "get_server_settings is only available for devices 5.x.x and up, please update your device."
        )

    @override
    @positional_deprecated("http_enable", "http_port", "https_enable", "https_port")
    def set_server_settings(
        self,
        *,
        http_enable: bool | None = None,
        http_port: int | None = None,
        https_enable: bool | None = None,
        https_port: int | None = None,
    ) -> None:
        raise NotImplementedError(
            "set_server_settings is only available for devices 5.x.x and up, please update your device."
        )

    @override
    def get_global_measurement(self) -> dict[str, Any]:
        raise NotImplementedError(
            "get_global_measurement is only available for devices 5.x.x and up, please update your device."
        )

    @override
    def get_outputs_list(self) -> list[dict[str, Any]]:
        raise NotImplementedError(
            "get_outputs_list is only available for devices 5.x.x and up, please update your device."
        )

    @override
    def get_output_groups(self) -> list[dict[str, Any]]:
        raise FeatureNotSupported("Output groups are only supported on firmware 5.4.0 and newer.")

    @override
    def get_output_group(self, group_id: int) -> dict[str, Any]:
        raise FeatureNotSupported("Output groups are only supported on firmware 5.4.0 and newer.")

    @override
    def set_output_group(
        self,
        group_id: int,
        name: str | None = None,
        power_up_state: OutputPowerUpState | None = None,
        reset_delay: int | None = None,
        outputs: dict[int, int] | None = None,
    ) -> None:
        raise FeatureNotSupported("Output groups are only supported on firmware 5.4.0 and newer.")

    @override
    def set_output_group_id(self, output_id: int, group_id: int) -> None:
        raise FeatureNotSupported("Output groups are only supported on firmware 5.4.0 and newer.")

    @override
    def set_output_group_action(self, group_id: int, action: OutputAction) -> None:
        raise FeatureNotSupported("Output groups are only supported on firmware 5.4.0 and newer.")

    @override
    def switch_output_group(self, group_id: int, state: bool) -> None:
        raise FeatureNotSupported("Output groups are only supported on firmware 5.4.0 and newer.")

    @override
    @positional_deprecated("enabled")
    def set_output_group_schedule(self, group_id: int, schedule_id: int, *, enabled: bool | None = None) -> None:
        raise FeatureNotSupported("Output groups are only supported on firmware 5.4.0 and newer.")

    @override
    @positional_deprecated("enabled")
    def set_output_group_schedule_by_name(
        self, group_id: int, schedule_name: str, *, enabled: bool | None = None
    ) -> None:
        raise FeatureNotSupported("Output groups are only supported on firmware 5.4.0 and newer.")

    @override
    def has_nbus(self) -> bool:
        self.logger.debug(f"Checking for NBUS on device {self.host}, its firmware has none")
        return False

    @override
    def detect_nbus_hardware(self) -> bool | None:
        raise FeatureNotSupported("NBUS is only supported on firmware 5.4.0 and newer.")

    @override
    def get_nbus_settings(self) -> dict[str, Any]:
        raise FeatureNotSupported("NBUS is only supported on firmware 5.4.0 and newer.")

    @override
    @positional_deprecated("enabled", "role")
    def set_nbus_settings(self, *, enabled: bool | None = None, role: NbusRole | None = None) -> None:
        raise FeatureNotSupported("NBUS is only supported on firmware 5.4.0 and newer.")

    @override
    def discover_nbus_devices(self, timeout: float = NBUS_DISCOVER_TIMEOUT) -> list[dict[str, Any]]:
        raise FeatureNotSupported("NBUS is only supported on firmware 5.4.0 and newer.")

    @override
    def get_nbus_devices(self) -> list[dict[str, Any]]:
        raise FeatureNotSupported("NBUS is only supported on firmware 5.4.0 and newer.")

    @override
    def delete_nbus_device(self, device_sn: str) -> None:
        raise FeatureNotSupported("NBUS is only supported on firmware 5.4.0 and newer.")

    @override
    def locate_nbus_device(self, device_sn: str) -> None:
        raise FeatureNotSupported("NBUS is only supported on firmware 5.4.0 and newer.")

    @override
    def set_nbus_device_order(self, device_sns: list[str]) -> None:
        raise FeatureNotSupported("NBUS is only supported on firmware 5.4.0 and newer.")

    @override
    def set_nbus_device_group(self, device_sn: str, group_id: int) -> None:
        raise FeatureNotSupported("NBUS is only supported on firmware 5.4.0 and newer.")

    @override
    def get_nbus_mapping(self) -> list[dict[str, Any]]:
        raise FeatureNotSupported("NBUS is only supported on firmware 5.4.0 and newer.")

    @override
    def get_firmware_updates_list(self) -> list[dict[str, Any]]:
        raise FeatureNotSupported(
            "Checking for firmware updates is only supported on firmware 5.1.0 and newer, please update your device."
        )

    @override
    def is_update_available(self) -> bool:
        raise FeatureNotSupported(
            "Checking for firmware updates is only supported on firmware 5.1.0 and newer, please update your device."
        )

    @override
    @positional_deprecated("include_low_level_system", "version")
    def update_firmware_online(
        self, *, include_low_level_system: bool = False, version: str | None = None
    ) -> NETIODevice:
        raise FeatureNotSupported(
            "The online firmware update is only supported on firmware 5.1.0 and newer, please update your device."
        )

    @override
    def update_firmware_incl_low_level_online(self, version: str | None = None) -> NETIODevice:
        raise FeatureNotSupported(
            "The online firmware update is only supported on firmware 5.1.0 and newer, please update your device."
        )

    @override
    def get_system_lock(self) -> dict[str, Any]:
        raise NotImplementedError(
            "get_system_lock is only available for devices 5.x.x and up, please update your device."
        )

    @override
    def get_system_notifications(self) -> list[dict[str, Any]]:
        raise NotImplementedError(
            "get_system_notifications is only available for devices 5.x.x and up, please update your device."
        )
