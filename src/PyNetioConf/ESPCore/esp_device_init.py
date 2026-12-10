"""
Creates the device object for a device: logs in over the WebSocket API, reads the firmware version from the handshake
and picks the device class for it.
"""

import logging
import re
import ssl
from time import sleep
from typing import TYPE_CHECKING, Any, Optional

from ..constants import WS_DEFAULT_TIMEOUT
from ..exceptions import AuthError, CommunicationError, InvalidParameterValueError
from ..netio_device import NETIODevice
from . import ws_api
from .ws_transport import Connection, connect_device

if TYPE_CHECKING:
    from ..NetioManager import NetioManager

logger = logging.getLogger(__name__)


def _setup_ssl(**kwargs: Any) -> tuple[ssl.SSLContext, dict[str, Any]]:
    """
    Builds the TLS settings of a wss:// connection from the ssl_* keyword arguments: ssl_ciphers, ssl_ca_cert_path,
    ssl_ecdh_curve, ssl_ca_certs, ssl_certfile, ssl_keyfile, ssl_password, ssl_check_hostname, ssl_cert_reqs and
    ssl_context. By default neither the certificate nor the host name is checked.

    Returns
    -------
    tuple[ssl.SSLContext, dict[str, Any]]
        The context built from the arguments, and the ssl_options a device object keeps, whose "context" is
        ssl_context when given, else the built context.

    Raises
    ------
    TypeError
        ssl_ecdh_curve isn't a str.
    ValueError
        ssl_check_hostname is True while ssl_cert_reqs is ssl.CERT_NONE or not given, or ssl_ecdh_curve names an
        unknown curve.
    ssl.SSLError
        No cipher of ssl_ciphers can be used, or a certificate or key file isn't valid.
    OSError
        The file of ssl_ca_certs, ssl_certfile or ssl_keyfile can't be read.
    """
    # Allows TLS 1.2 and 1.3; the devices speak 1.2
    _ssl_context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)

    DEFAULT_CIPHER_SUITES = [
        # RSA
        "TLS_RSA_WITH_AES_256_GCM_SHA384",
        "TLS_RSA_WITH_AES_256_CCM",
        "TLS_RSA_WITH_AES_128_GCM_SHA256",
        "TLS_RSA_WITH_AES_128_CCM",
        "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
        "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"
        # ECC
        "TLS_ECDHE_ECDSA_WITH_AES_256_SHA384",
        "TLS_ECDHE_ECDSA_WITH_AES_128_SHA256",
        "TLS_ECDHE_ECDSA_WITH_AES_256_SHA",
        "TLS_ECDHE_ECDSA_WITH_AES_128_SHA",
        "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
        "TLS_ECDHE_ECDSA_WITH_AES_256_CCM",
        "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384",
        "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA",
        "TLS_ECDHE_ECDSA_WITH_AES_256_CCM_8",
        "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
        "TLS_ECDHE_ECDSA_WITH_AES_128_CCM",
        "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256",
        "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA",
        "TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8",
        "TLS_ECDH_RSA_WITH_AES_256_GCM_SHA384",
        "TLS_ECDH_RSA_WITH_AES_256_CBC_SHA384",
        "TLS_ECDH_RSA_WITH_AES_256_CBC_SHA",
        "TLS_ECDH_ECDSA_WITH_AES_256_GCM_SHA384",
        "TLS_ECDH_ECDSA_WITH_AES_256_CBC_SHA384",
        "TLS_ECDH_ECDSA_WITH_AES_256_CBC_SHA",
        "TLS_ECDH_RSA_WITH_AES_128_GCM_SHA256",
        "TLS_ECDH_RSA_WITH_AES_128_CBC_SHA256",
        "TLS_ECDH_RSA_WITH_AES_128_CBC_SHA",
        "TLS_ECDH_ECDSA_WITH_AES_128_GCM_SHA256",
        "TLS_ECDH_ECDSA_WITH_AES_128_CBC_SHA256",
        "TLS_ECDH_ECDSA_WITH_AES_128_CBC_SHA",
    ]

    cipher_suites = ":".join(DEFAULT_CIPHER_SUITES)

    ssl_options: dict[str, Any] = {}
    if kwargs.get("ssl_ciphers", None) is not None:
        ssl_options["ciphers"] = kwargs.get("ssl_ciphers", cipher_suites)
        _ssl_context.set_ciphers(kwargs.get("ssl_ciphers", cipher_suites))
    else:
        ssl_options["ciphers"] = cipher_suites
        _ssl_context.set_ciphers(cipher_suites)

    if kwargs.get("ssl_ca_cert_path", None) is not None:
        ssl_options["ca_cert_path"] = kwargs.get("ssl_ca_cert_path")
        _ssl_context.load_verify_locations(capath=kwargs.get("ssl_ca_cert_path"))

    if kwargs.get("ssl_ecdh_curve", None) is not None:
        ecdh_curve = kwargs.get("ssl_ecdh_curve")
        if type(ecdh_curve) is str:
            ssl_options["ecdh_curve"] = ecdh_curve
            _ssl_context.set_ecdh_curve(ecdh_curve)
        else:
            raise TypeError("ssl_ecdh_curve must be a str")

    if kwargs.get("ssl_ca_certs", None) is not None:
        ssl_options["ca_certs"] = kwargs.get("ssl_ca_certs")
        _ssl_context.load_verify_locations(cafile=kwargs.get("ssl_ca_certs"))

    if kwargs.get("ssl_certfile", None) is not None:
        ssl_options["certfile"] = kwargs.get("ssl_certfile")

        if kwargs.get("ssl_keyfile", None) is not None:
            ssl_options["keyfile"] = kwargs.get("ssl_keyfile")
            if kwargs.get("ssl_password", None) is not None:
                ssl_options["password"] = kwargs.get("ssl_password")
                _ssl_context.load_cert_chain(
                    kwargs["ssl_certfile"],
                    kwargs["ssl_keyfile"],
                    kwargs["ssl_password"],
                )
            else:
                _ssl_context.load_cert_chain(kwargs["ssl_certfile"], kwargs["ssl_keyfile"])
        else:
            _ssl_context.load_cert_chain(kwargs["ssl_certfile"])

    if kwargs.get("ssl_check_hostname", None) is not None:
        check_hostname = kwargs.get("ssl_check_hostname")
        if type(check_hostname) is bool:
            ssl_options["check_hostname"] = check_hostname
            _ssl_context.check_hostname = check_hostname
    else:
        ssl_options["check_hostname"] = False
        _ssl_context.check_hostname = False

    if kwargs.get("ssl_cert_reqs", None) is not None:
        cert_req = kwargs.get("ssl_cert_reqs")
        if type(cert_req) is ssl.VerifyMode:
            ssl_options["cert_reqs"] = cert_req
            _ssl_context.verify_mode = cert_req
    else:
        ssl_options["cert_reqs"] = ssl.CERT_NONE
        _ssl_context.verify_mode = ssl.CERT_NONE

    ssl_options["context"] = kwargs.get("ssl_context", _ssl_context)
    return (_ssl_context, ssl_options)


def _try_connect_websocket(
    host: str, use_https: bool, try_count: int, port: int | None = None, **kwargs: dict[str, Any]
) -> Connection:
    """
    Opens a WebSocket connection to the device, over HTTPS with the TLS settings _setup_ssl() builds from kwargs, in up
    to try_count attempts with a second's pause after a failed one. Sets its timeout to WS_DEFAULT_TIMEOUT seconds.

    Parameters
    ----------
    host : str
        The device's IP address or host name, without a scheme, a path or a port.
    use_https : bool
        Connect over wss:// instead of ws://.
    try_count : int
        The number of connection attempts.
    port : int | None
        The port of the device's web server, None for the scheme's own one.
    **kwargs : dict[str, Any]
        The ssl_* options of _setup_ssl(), used with use_https; what _setup_ssl() raises goes through.

    Returns
    -------
    Connection
        The open connection.

    Raises
    ------
    CommunicationError
        No attempt opened a connection.
    """
    ssl_options: dict[str, Any] | None = None
    _ssl_context: ssl.SSLContext | None = None
    if use_https:
        _ssl_context, ssl_options = _setup_ssl(**kwargs)

    logger.debug(f"Attempting WebSocket connection to {host}")
    ws: Connection | None = None
    last_error: Exception | None = None
    for attempt in range(try_count):
        logger.debug(f"{host} WebSocket connection attempt {attempt + 1}/{try_count}")
        try:
            ws = connect_device(host, use_https, ssl_options, port)
            logger.debug(f"Successfully connected to {host}")
            break
        except Exception as e:
            last_error = e
            logger.debug(f"Connection to {host} failed on {attempt + 1}/{try_count}: {e!r}")
            sleep(1)
            continue

    if ws is None:
        raise CommunicationError(
            f"Couldn't open a WebSocket connection to {host} in {try_count} attempts: {last_error!r}"
        ) from last_error
    logger.debug(f"Setting default timeout for {host}.")
    ws.settimeout(WS_DEFAULT_TIMEOUT)
    return ws


def initialize_esp(
    host: str,
    username: str,
    password: str,
    keep_alive: bool = True,
    netio_manager: Optional["NetioManager"] = None,
    use_https: bool = False,
    port: int | None = None,
    **kwargs: Any,
) -> NETIODevice:
    """
    Connects and logs in to a device, reads its firmware version from the WebSocket handshake and returns a device
    object of the class for that version. NetioManager calls it.

    Parameters
    ----------
    host : str
        The device's IP address or host name, without a scheme, a path or a port.
    username : str
        The user to log in as.
    password : str
        The user's password.
    keep_alive : bool
        Passed to the device object: whether it keeps its session alive.
    netio_manager : Optional["NetioManager"]
        The manager the device object belongs to. Required.
    use_https : bool
        Connect over wss:// instead of ws://.
    port : int | None
        The port of the device's web server, None for the scheme's own one.
    **kwargs : Any
        The ssl_* options of _setup_ssl(), and ws_expected: True for a device known to answer over WebSocket, as after
        a firmware update, gives 15 connection attempts instead of 3.

    Returns
    -------
    NETIODevice
        ESP540Device for firmware 5.4 or a later 5.x, ESP530Device for 5.3, ESP520Device for 5.2, ESP500Device for 5.1
        and ESP5BetaDevice for 5.0. ESP400Device, the class for firmware 4.x over the HTTP JSON API, when the WebSocket
        connection or login fails for any reason but refused credentials.

    Raises
    ------
    InvalidParameterValueError
        netio_manager is None, or the firmware's major version isn't supported.
    AuthError
        The device refused the credentials.
    CommunicationError
        The device can't be reached, or stopped answering while its device object initialized.
    """
    if netio_manager is None:
        raise InvalidParameterValueError

    ws: Connection | None = None
    version = 4  # Kept when the WebSocket connection or the login fails: the device is taken for firmware 4.x
    minor = 0
    patch = 0
    # Set before the try for the type checker, the 5.x branches below are only reached once the try has set both
    hello_response: dict[str, Any] = {}
    ssl_options: dict[str, Any] = {}
    try:
        # A device known to answer over WebSocket (ws_expected, after a firmware update) gets more attempts
        try_count = 3 if not kwargs.get("ws_expected", False) else 15
        # Built over HTTP as well, so the device object has them when network.set_server_settings() switches it to HTTPS
        ssl_options = _setup_ssl(**kwargs)[1]

        ws = _try_connect_websocket(host, use_https, try_count, port, **kwargs)
        ws_req_id = 0

        hello_response = ws_api.device_init_request(ws, ws_req_id, "HELO", host)
        ws_req_id += 1
        ws_api.device_init_login(
            ws,
            ws_req_id,
            hello_response["data"]["localTimestamp"],
            hello_response["data"]["publicKey"],
            username,
            password,
            host,
        )
        ws_req_id += 1
        try:
            version_str = hello_response["data"]["device"]["fwVersion"]
            version_pattern = r"(\d+)\.(\d+)\.(\d+)"
            match = re.search(version_pattern, version_str)
            if match:
                version, minor, patch = match.groups()
        except KeyError:
            logger.debug("Version not found in HELO message, fetching from system/info instead")
            system_info = ws_api.device_init_request(ws, ws_req_id, "SUBSCRIBE", host, "system/info")
            ws_req_id += 2  # The SUBSCRIBE and its UNSUBSCRIBE
            version_str = system_info["data"]["fwVersion"]
            version_pattern = r"(\d+)\.(\d+)\.(\d+)"
            match = re.search(version_pattern, version_str)
            if match:
                version, minor, patch = match.groups()
            else:
                logger.warning(
                    f"WebSocket on {host} is connected but version couldn't be verified, defaulting to 5beta firmware"
                )
                version, minor, patch = 5, 0, 0
    except AuthError:
        # The device refused the credentials, it does have the WebSocket API, so no fallback to older firmware
        ws_api.close_connection(ws)
        raise
    except Exception:
        # A connection that was opened is closed, so the device doesn't keep a session for it
        ws_api.close_connection(ws, graceful=False)
        ws_req_id = 0
        ws = None

    if int(version) == 2:
        from .esp_200_device import ESP200Device

        netio_device = ESP200Device(
            host,
            username,
            password,
            "",
            "",
            keep_alive,
            netio_manager,
            use_https,
            port,
        )
        return netio_device

    if int(version) == 3:
        from .esp_300_device import ESP300Device

        netio_device = ESP300Device(
            host,
            username,
            password,
            "",
            "",
            keep_alive,
            netio_manager,
            use_https,
            port,
        )
        return netio_device

    if int(version) == 4:
        from .esp_400_device import ESP400Device

        netio_device = ESP400Device(
            host,
            username,
            password,
            "",
            "",
            keep_alive,
            netio_manager,
            use_https,
            port,
        )
        return netio_device

    if int(version) == 5:
        try:
            if int(minor) >= 4:
                from .esp_540_device import ESP540Device

                netio_device = ESP540Device(
                    host,
                    username,
                    password,
                    "",
                    "",
                    keep_alive,
                    netio_manager,
                    use_https,
                    ws_connection=ws,
                    ws_req_id=ws_req_id,
                    is_ws_auth=True if ws is not None else False,
                    ws_helo_data=hello_response,
                    device_version=(int(version), int(minor), int(patch)),
                    ssl_options=ssl_options,
                    port=port,
                )
                return netio_device
            if int(minor) == 3:
                from .esp_530_device import ESP530Device

                netio_device = ESP530Device(
                    host,
                    username,
                    password,
                    "",
                    "",
                    keep_alive,
                    netio_manager,
                    use_https,
                    ws_connection=ws,
                    ws_req_id=ws_req_id,
                    is_ws_auth=True if ws is not None else False,
                    ws_helo_data=hello_response,
                    device_version=(int(version), int(minor), int(patch)),
                    ssl_options=ssl_options,
                    port=port,
                )
                return netio_device
            if int(minor) == 2:
                from .esp_520_device import ESP520Device

                netio_device = ESP520Device(
                    host,
                    username,
                    password,
                    "",
                    "",
                    keep_alive,
                    netio_manager,
                    use_https,
                    ws_connection=ws,
                    ws_req_id=ws_req_id,
                    is_ws_auth=True if ws is not None else False,
                    ws_helo_data=hello_response,
                    device_version=(int(version), int(minor), int(patch)),
                    ssl_options=ssl_options,
                    port=port,
                )
                return netio_device
            if int(minor) == 1:
                from .esp_500_device import ESP500Device

                netio_device = ESP500Device(
                    host,
                    username,
                    password,
                    "",
                    "",
                    keep_alive,
                    netio_manager,
                    use_https,
                    ws_connection=ws,
                    ws_req_id=ws_req_id,
                    is_ws_auth=True if ws is not None else False,
                    ws_helo_data=hello_response,
                    device_version=(int(version), int(minor), int(patch)),
                    ssl_options=ssl_options,
                    port=port,
                )
                return netio_device
            from .esp_5beta_device import ESP5BetaDevice

            # ESP5BetaDevice opens a connection of its own
            ws_api.close_connection(ws)
            ws = None
            netio_device = ESP5BetaDevice(
                host,
                username,
                password,
                "",
                "",
                keep_alive,
                netio_manager,
                use_https,
            )
            return netio_device
        except BaseException:
            # A device object that failed to initialize didn't take the connection over, close it so the device
            # doesn't keep a session for it
            ws_api.close_connection(ws, graceful=False)
            raise

    raise InvalidParameterValueError(f"There is no firmware with major version {version} supported")
