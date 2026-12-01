"""
Module for managing NETIO devices across a session without creating multiple connections to the same device.
"""

import atexit
import re
from typing import Any

import requests

from PyNetioConf.exceptions import CommunicationError, InvalidParameterValueError

from .ESPCore import esp_api, esp_device_init
from .netio_device import NETIODevice


class NetioManager:
    """
    A class to create and manage NETIO devices across a session.
    """

    def __init__(self) -> None:
        self._connected_devices: list[NETIODevice] = list()
        atexit.register(self.logout_all)

    def logout_all(self) -> None:
        """
        Logs out of all connected devices, keeps the device list, but invalidates the sessions, if a request will be
        sent to any of the devices, a new session will be created.
        """
        for device in self._connected_devices:
            if device.session_id != "" or device.ws is not None:
                device.logout()

    def init_device(
        self,
        host: str,
        username: str,
        password: str,
        keep_alive: bool = True,
        use_https: bool = False,
        *,
        port: int | None = None,
        **kwargs: Any,
    ) -> NETIODevice:
        """
        Initialize a Netio device object, create a connection to the device, get its platform type and return
        an object based on that platform.

        Parameters
        ----------
        host: str
            Device IP address or hostname, without any URL parts such as 'http://' and without a port
        username: str
            Username that will be used to log in to the device. (Note many actions require administrator privileges)
        password: str
            Password for the user.
        keep_alive: bool
            If True, the connection will be kept alive by sending a keep alive packet every 120 seconds.
        use_https: bool
            Makes the communication with the device based on HTTPs, the protocol must be enabled on the device
            in the security settings.
        port: int | None
            The port of the device's web server, for one that doesn't listen on its scheme's own port. None is that
            port: 80 for HTTP, 443 for HTTPS.
        kwargs: dict[str, Any]
            Used mainly for setting up custom SSL options while using HTTPS

        Returns
        -------
            NETIODevice compatible object based on the platform of the connected device. A device this manager is
            already connected to as the same user, over the same scheme, gives the object it has, with no new session:
            at the same host and port, or, on 5.x firmware, the same device under another address. A changed password
            logs that object in again. Another user gets an object and a session of their own.

        Raises
        ------
        InvalidParameterValueError
            The host holds a scheme, a path or a port, or the port isn't a whole number from 1 to 65535. Nothing is
            sent.
        CommunicationError
            The device can't be reached.
        """
        self._check_target(host, port)
        existing = self._connected(host, port, username, use_https)
        if existing is not None:
            return self._reuse(existing, password)
        try:
            netio_device = esp_device_init.initialize_esp(
                host, username, password, keep_alive, self, use_https, port, **kwargs
            )
        except requests.exceptions.ConnectionError as error:
            raise CommunicationError(f"Couldn't connect to device {host}: {error}") from error
        return self._adopt(netio_device)

    def _connected(self, host: str, port: int | None, username: str, use_https: bool) -> NETIODevice | None:
        """The device object this manager has for the user at this host, port and scheme, None without one."""
        for device in self._connected_devices:
            if (device.host, device.port, device.username, device.use_https) == (host, port, username, use_https):
                return device
        return None

    @staticmethod
    def _reuse(device: NETIODevice, password: str) -> NETIODevice:
        """The device object the manager already has, logged in again when the password isn't the one it has."""
        if password != device.password:
            _ = device.login(device.username, password, logout=True)
        return device

    def _adopt(self, netio_device: NETIODevice) -> NETIODevice:
        """
        Takes a newly connected device object into the device list and returns it. When the manager already has an
        object for the same device, by its serial number, and the same user and scheme, the new session is closed and
        that object returned: the same device reached under another address.
        """
        if netio_device.sn_number:
            for device in self._connected_devices:
                same = (device.sn_number, device.username, device.use_https) == (
                    netio_device.sn_number,
                    netio_device.username,
                    netio_device.use_https,
                )
                if same:
                    netio_device.logout()
                    return self._reuse(device, netio_device.password)
        self._connected_devices.append(netio_device)
        return netio_device

    @staticmethod
    def _check_target(host: str, port: int | None) -> None:
        """Raises InvalidParameterValueError unless host is an address or a name alone and port a port or None."""
        if not isinstance(host, str) or not host or "/" in host or esp_api.port_in_host(host) is not None:
            raise InvalidParameterValueError(
                f"The host has to be an IP address or a hostname without a scheme, a path or a port, not {host!r}. "
                "The port goes into the port argument."
            )
        if port is not None and (isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535):
            raise InvalidParameterValueError(f"port has to be a whole number from 1 to 65535 or None, not {port!r}")

    def update_device(self, netio_device: NETIODevice, **kwargs: Any) -> NETIODevice:
        """
        Update the device object in the device list and return its new instance,
        main use for updating firmware between major versions.

        Parameters
        ----------
        netio_device: NETIODevice
            The device object to update.

        Returns
        -------
            The updated device object.
        """
        index = self._device_index(netio_device)
        updated_device = esp_device_init.initialize_esp(
            netio_device.host,
            netio_device.username,
            netio_device.password,
            netio_device._keep_alive_flag,
            self,
            netio_device.use_https,
            netio_device.port,
            **kwargs,
        )
        self._connected_devices[index] = updated_device
        return updated_device

    def _device_index(self, netio_device: NETIODevice) -> int:
        """
        The device's place in the device list: the object itself, else the entry for its host and port, which an
        earlier update through the same object put there.
        """
        for index, device in enumerate(self._connected_devices):
            if device is netio_device:
                return index
        for index, device in enumerate(self._connected_devices):
            if device.host == netio_device.host and device.port == netio_device.port:
                return index
        raise CommunicationError("Device could not be reinstated after update.")

    @staticmethod
    def parse_fw_version(host: str) -> tuple[int, int, int]:
        """
        Parse the firmware info string and return the version numbers.

        Parameters
        ----------
        host: str
            The URL of the device.

        Returns
        -------
            A tuple containing the major, minor and bugfix version numbers.
        """
        fw_info = NetioManager.get_info(host)["data"]["version"]
        fw_version = fw_info.split("-")[0]
        version_info = re.search(r"(\d+)\.(\d+)\.(\d+)", fw_version)

        if version_info:
            return (
                int(version_info.group(1)),
                int(version_info.group(2)),
                int(version_info.group(3)),
            )
        else:
            raise ValueError("Invalid firmware version string")

    @staticmethod
    def get_info(host: str) -> dict[str, Any]:
        """
        Get version information from the device.

        Parameters
        ----------
        host: str
            IP address of the device.
        Returns
        -------
            Dictionary containing the version info from the device
        """
        session = requests.Session()
        json_payload = {"sessionId": "", "action": "getVersion"}
        from urllib3.exceptions import MaxRetryError

        body = esp_api.json_body(json_payload)
        try:
            response = session.post(f"http://{host}/api", data=body, headers=esp_api.JSON_HEADERS, timeout=300)
        except MaxRetryError:
            from time import sleep

            sleep(5)
            response = session.get(f"http://{host}/api", data=body, headers=esp_api.JSON_HEADERS, timeout=300)

        if "data" not in response.json():
            raise ConnectionError("Invalid response from device")
        return response.json()

    @staticmethod
    def esp_get_platform(host: str) -> tuple[str, str]:
        """
        Get platform information from the device, as well as the serial number.

        Parameters
        ----------
        host: str
            URL of the device.

        Returns
        -------
            A tuple containing the platform type and the serial number.
        """
        json_response = NetioManager.get_info(host)

        if "platform" not in json_response["data"]:
            raise ValueError("Invalid response from device")  # todo custom exception

        return json_response["data"]["platform"], json_response["data"]["deviceSN"]
