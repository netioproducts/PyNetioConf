"""
Module for managing NETIO devices across a session without creating multiple connections to the same device.
"""

import atexit
import re
from typing import Any

import requests

from PyNetioConf.exceptions import CommunicationError, InvalidParameterValueError

from .constants import PORT_MAX
from .deprecation import positional_deprecated
from .ESPCore import esp_api, esp_device_init
from .netio_device import NETIODevice


class NetioManager:
    """
    Creates the device objects and keeps them, so init_device() gives the object the manager already has for the same
    device, user and scheme. The manager stays alive until the interpreter exits, and then logs out of every device it
    has.
    """

    def __init__(self) -> None:
        self._connected_devices: list[NETIODevice] = list()
        atexit.register(self.logout_all)

    def logout_all(self) -> None:
        """
        Logs out of every device the manager has. The device objects stay, and a request through one logs in again.
        """
        for device in self._connected_devices:
            if device.session_id != "" or device.ws is not None:
                device.logout()

    @positional_deprecated("keep_alive", "use_https")
    def init_device(
        self,
        host: str,
        username: str,
        password: str,
        *,
        keep_alive: bool = True,
        use_https: bool = False,
        port: int | None = None,
        **kwargs: Any,
    ) -> NETIODevice:
        """
        Connects to a device, logs in and returns its device object, of the class for the device's firmware version.

        Parameters
        ----------
        host : str
            The device's IP address or host name, without a scheme such as 'http://', a path or a port.
        username : str
            The user to log in as. The user's privileges decide what the device object can do.
        password : str
            The user's password.
        keep_alive : bool
            Whether the device object pings the device every 120 s to keep its session open. On firmware 5.1.x it
            sends nothing.
        use_https : bool
            Whether to connect over HTTPS, which the device's web server has to have enabled. Except on the 5.0.x
            beta, it silences urllib3's InsecureRequestWarning for the whole process.
        port : int | None
            The port of the device's web server, for one that doesn't listen on its scheme's own port. None is that
            port: 80 for HTTP, 443 for HTTPS. The 5.0.x beta ignores it.
        **kwargs : Any
            The TLS settings of the WebSocket connection on firmware 5.1.0 and newer, used whenever the device object
            connects over HTTPS, also after it follows the device's web server to HTTPS; the 5.0.x beta ignores them.
            By default neither the device's certificate nor its host name is checked. The library's other HTTPS
            connections, on firmware older than 5.1.0 and for the uploads on 5.1.x, never check them.

            - ssl_context (ssl.SSLContext): used as it is, in place of the settings below. None is as not given.
            - ssl_cert_reqs (ssl.VerifyMode): whether the certificate is checked, ssl.CERT_NONE by default.
            - ssl_check_hostname (bool): whether the host name is checked, False by default. True needs ssl_cert_reqs
              ssl.CERT_REQUIRED or ssl.CERT_OPTIONAL.
            - ssl_ca_certs (str): a file of CA certificates to check the certificate against.
            - ssl_ca_cert_path (str): a directory of CA certificates, the capath of load_verify_locations().
            - ssl_certfile, ssl_keyfile, ssl_password (str): a client certificate, its key and the key's password.
              Without ssl_keyfile the key is in ssl_certfile.
            - ssl_ciphers (str): the cipher suites, in OpenSSL's format.
            - ssl_ecdh_curve (str): the curve for the ECDH key exchange.

        Returns
        -------
        NETIODevice
            The device object. The object the manager already has for the same device, user and scheme comes back
            with its own keep-alive and TLS settings. For the same host and port, it comes back without a new session.
            For another address, on firmware 5.1.0 and newer, it comes back after a session opened to read the
            device's serial number and closed again. A changed password logs that object in again. Another user gets
            an object and a session of their own.

        Raises
        ------
        InvalidParameterValueError
            The host holds a scheme, a path or a port, or the port isn't a whole number from 1 to 65535; nothing is
            sent. Or, after connecting, the device's firmware has a major version other than 2 to 5.
        ValueError
            The host has one colon without a number after it, such as 'device:abc'. Or an ssl_* argument can't be
            used: ssl_keyfile or ssl_password without ssl_certfile, an unknown ssl_ecdh_curve, or ssl_check_hostname
            True without a certificate check. Nothing is sent.
        TypeError
            ssl_check_hostname isn't a bool, ssl_cert_reqs isn't an ssl.VerifyMode, or ssl_ecdh_curve isn't a str.
            Nothing is sent.
        ssl.SSLError, OSError
            The ciphers of ssl_ciphers, or a file of ssl_ca_certs, ssl_certfile or ssl_keyfile, can't be used. Nothing
            is sent.
        AuthError
            Firmware 5.x refuses the login.
        CommunicationError
            The device can't be reached, or firmware 2.x to 4.x refuses the login.
        requests.exceptions.RequestException
            Firmware 2.x to 4.x, or a device taken for it when the WebSocket connection fails, doesn't reply in time or
            replies with something other than JSON.
        """
        self._check_target(host, port)
        existing = self._connected(host, port, username, use_https=use_https)
        if existing is not None:
            return self._reuse(existing, password)
        try:
            netio_device = esp_device_init.initialize_esp(
                host,
                username,
                password,
                keep_alive=keep_alive,
                netio_manager=self,
                use_https=use_https,
                port=port,
                **kwargs,
            )
        except requests.exceptions.ConnectionError as error:
            raise CommunicationError(f"Couldn't connect to device {host}: {error}") from error
        return self._adopt(netio_device)

    def _connected(self, host: str, port: int | None, username: str, *, use_https: bool) -> NETIODevice | None:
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
        if port is not None and (isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= PORT_MAX):
            raise InvalidParameterValueError(
                f"port has to be a whole number from 1 to {PORT_MAX} or None, not {port!r}"
            )

    def update_device(self, netio_device: NETIODevice, **kwargs: Any) -> NETIODevice:
        """
        Creates a new device object for a device, such as after a firmware update, and puts it in the old object's
        place. The firmware update methods call it. It doesn't log the old object out.

        Parameters
        ----------
        netio_device : NETIODevice
            The old device object. Without it in its list, the manager replaces the object it has for the same host
            and port.
        **kwargs : Any
            The TLS settings, as init_device() takes them. The old object's aren't carried over. And ws_expected: True
            for a device known to answer over WebSocket, as after a firmware update, gives 15 connection attempts
            instead of 3.

        Returns
        -------
        NETIODevice
            The new device object, of the class for the device's firmware version, logged in with the old object's
            user, password, scheme, port and keep-alive.

        Raises
        ------
        CommunicationError
            The manager has neither the object nor one for its host and port, and nothing is sent. Or the device can't
            be reached, or firmware 2.x to 4.x refuses the login.
        AuthError
            Firmware 5.x refuses the login.
        InvalidParameterValueError
            After connecting, the device's firmware has a major version other than 2 to 5.
        requests.exceptions.RequestException
            Firmware 2.x to 4.x, or a device taken for it when the WebSocket connection fails, doesn't reply in time or
            replies with something other than JSON.
        """
        index = self._device_index(netio_device)
        updated_device = esp_device_init.initialize_esp(
            netio_device.host,
            netio_device.username,
            netio_device.password,
            keep_alive=netio_device._keep_alive_flag,
            netio_manager=self,
            use_https=netio_device.use_https,
            port=netio_device.port,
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
        Reads the device's firmware version through the JSON API of firmware 2.x to 4.x, as get_info() does.

        Parameters
        ----------
        host : str
            The device's IP address or host name.

        Returns
        -------
        tuple[int, int, int]
            The major, minor and patch version.

        Raises
        ------
        requests.exceptions.RequestException
            The device can't be reached, doesn't reply within 300 s, or replies with something other than JSON.
        ConnectionError
            The reply has no data.
        KeyError
            The reply's data has no version.
        ValueError
            The version has no major, minor and patch number.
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
        raise ValueError("Invalid firmware version string")

    @staticmethod
    def get_info(host: str) -> dict[str, Any]:
        """
        Reads the device's version information through the JSON API of firmware 2.x to 4.x: a getVersion request
        without a session, over plain HTTP to /api on port 80.

        Parameters
        ----------
        host : str
            The device's IP address or host name.

        Returns
        -------
        dict[str, Any]
            The device's reply, the information in its data.

        Raises
        ------
        requests.exceptions.RequestException
            The device can't be reached, doesn't reply within 300 s, or replies with something other than JSON.
        ConnectionError
            The reply has no data.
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
        Reads the device's platform and serial number through the JSON API of firmware 2.x to 4.x, as get_info()
        does.

        Parameters
        ----------
        host : str
            The device's IP address or host name.

        Returns
        -------
        tuple[str, str]
            The platform and the serial number, the reply's platform and deviceSN.

        Raises
        ------
        requests.exceptions.RequestException
            The device can't be reached, doesn't reply within 300 s, or replies with something other than JSON.
        ConnectionError
            The reply has no data.
        ValueError
            The reply's data has no platform.
        KeyError
            The reply's data has no deviceSN.
        """
        json_response = NetioManager.get_info(host)

        if "platform" not in json_response["data"]:
            raise ValueError("Invalid response from device")

        return json_response["data"]["platform"], json_response["data"]["deviceSN"]
