"""
Creates the device object for a device: logs in over the WebSocket API, reads the firmware version from the handshake
and picks the device class for it.
"""

import logging
import re
import ssl
from dataclasses import dataclass
from time import sleep
from typing import TYPE_CHECKING, Any, Optional, TypedDict

from ..constants import WS_DEFAULT_TIMEOUT
from ..exceptions import AuthError, CommunicationError, InvalidParameterValueError
from ..netio_device import NETIODevice
from . import ws_api
from .ws_transport import Connection, connect_device

if TYPE_CHECKING:
    from ..NetioManager import NetioManager
    from .esp_200_device import ESP200Device
    from .esp_300_device import ESP300Device
    from .esp_400_device import ESP400Device
    from .esp_500_device import ESP500Device
    from .esp_520_device import ESP520Device
    from .esp_530_device import ESP530Device
    from .esp_540_device import ESP540Device

    HttpDeviceClass = type[ESP200Device] | type[ESP300Device] | type[ESP400Device]
    WsDeviceClass = type[ESP500Device] | type[ESP520Device] | type[ESP530Device] | type[ESP540Device]
    # What every device class takes first: host, username, password, serial number and hostname
    DeviceArguments = tuple[str, str, str, str, str]


class DeviceFlags(TypedDict):
    """What every device class takes by keyword."""

    keep_alive: bool
    netio_manager: "NetioManager"
    use_https: bool


logger = logging.getLogger(__name__)

# A firmware version as major, minor, patch
Version = tuple[int, int, int]
VERSION = re.compile(r"(\d+)\.(\d+)\.(\d+)")
# What a device counts as when the WebSocket connection or the login fails, and when its HELO message has a version
# that can't be read: firmware 4.x, over the HTTP JSON API
FALLBACK_VERSION: Version = (4, 0, 0)
# What a device counts as when neither its HELO message nor system/info gives a version
BETA_VERSION: Version = (5, 0, 0)
# The major versions served over the HTTP JSON API, and the one served over the WebSocket API
ESP200_MAJOR = 2
ESP300_MAJOR = 3
ESP400_MAJOR = 4
WS_MAJOR = 5
# Major and minor of the first firmware of each device class of the WebSocket API; 5.0 has a class of its own
FIRST_500 = (5, 1)
FIRST_520 = (5, 2)
FIRST_530 = (5, 3)
FIRST_540 = (5, 4)
# Attempts to open the WebSocket connection: for any device, and for one known to answer (ws_expected)
CONNECT_ATTEMPTS = 3
CONNECT_ATTEMPTS_EXPECTED = 15


@dataclass
class _Session:
    """A logged-in WebSocket connection to a device and what the log-in told about it."""

    connection: Connection
    # The id of the next request on the connection
    request_id: int
    hello_response: dict[str, Any]
    version: Version
    ssl_options: dict[str, Any]


DEFAULT_CIPHER_SUITES = [
    # RSA
    "TLS_RSA_WITH_AES_256_GCM_SHA384",
    "TLS_RSA_WITH_AES_256_CCM",
    "TLS_RSA_WITH_AES_128_GCM_SHA256",
    "TLS_RSA_WITH_AES_128_CCM",
    "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
    "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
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
DEFAULT_CIPHERS = ":".join(DEFAULT_CIPHER_SUITES)


def _option(options: dict[str, Any], name: str) -> Any:
    """Returns an option's value, None when it isn't given."""
    return options[name] if name in options else None


def _apply_ciphers(context: ssl.SSLContext, ssl_options: dict[str, Any], options: dict[str, Any]) -> None:
    """Sets the cipher suites of ssl_ciphers, the default ones without it."""
    ciphers = _option(options, "ssl_ciphers")
    if ciphers is None:
        ciphers = DEFAULT_CIPHERS
    ssl_options["ciphers"] = ciphers
    context.set_ciphers(ciphers)


def _apply_ecdh_curve(context: ssl.SSLContext, ssl_options: dict[str, Any], options: dict[str, Any]) -> None:
    """Sets the curve of ssl_ecdh_curve when it is given."""
    ecdh_curve = _option(options, "ssl_ecdh_curve")
    if ecdh_curve is None:
        return
    if type(ecdh_curve) is not str:
        raise TypeError("ssl_ecdh_curve must be a str")
    ssl_options["ecdh_curve"] = ecdh_curve
    context.set_ecdh_curve(ecdh_curve)


def _load_client_certificate(context: ssl.SSLContext, ssl_options: dict[str, Any], options: dict[str, Any]) -> None:
    """
    Loads the client certificate of ssl_certfile when it is given. Its key is in ssl_keyfile, or in ssl_certfile
    itself without one; ssl_password is the key's password.
    """
    certfile = _option(options, "ssl_certfile")
    keyfile = _option(options, "ssl_keyfile")
    password = _option(options, "ssl_password")
    if certfile is None:
        for name, value in (("ssl_keyfile", keyfile), ("ssl_password", password)):
            if value is not None:
                raise ValueError(f"{name} needs ssl_certfile")
        return
    ssl_options["certfile"] = certfile
    if keyfile is not None:
        ssl_options["keyfile"] = keyfile
    if password is not None:
        ssl_options["password"] = password
    context.load_cert_chain(certfile, keyfile, password)


def _apply_checks(context: ssl.SSLContext, ssl_options: dict[str, Any], options: dict[str, Any]) -> None:
    """
    Sets the host name check of ssl_check_hostname and then the certificate requirement of ssl_cert_reqs. Without
    them neither is checked.
    """
    check_hostname = _option(options, "ssl_check_hostname")
    if check_hostname is None:
        check_hostname = False
    if type(check_hostname) is not bool:
        raise TypeError("ssl_check_hostname must be a bool")
    cert_reqs = _option(options, "ssl_cert_reqs")
    if cert_reqs is None:
        cert_reqs = ssl.CERT_NONE
    if type(cert_reqs) is not ssl.VerifyMode:
        raise TypeError("ssl_cert_reqs must be an ssl.VerifyMode")

    ssl_options["check_hostname"] = check_hostname
    context.check_hostname = check_hostname
    ssl_options["cert_reqs"] = cert_reqs
    context.verify_mode = cert_reqs


def _setup_ssl(**kwargs: Any) -> tuple[ssl.SSLContext, dict[str, Any]]:
    """
    Builds the TLS settings of a wss:// connection from the ssl_* keyword arguments: ssl_ciphers, ssl_ca_cert_path,
    ssl_ecdh_curve, ssl_ca_certs, ssl_certfile, ssl_keyfile, ssl_password, ssl_check_hostname, ssl_cert_reqs and
    ssl_context. By default neither the certificate nor the host name is checked.

    Returns
    -------
    tuple[ssl.SSLContext, dict[str, Any]]
        The context built from the arguments, and the ssl_options a device object keeps, whose "context" is
        ssl_context when given and not None, else the built context.

    Raises
    ------
    TypeError
        ssl_ecdh_curve isn't a str, ssl_check_hostname isn't a bool, or ssl_cert_reqs isn't an ssl.VerifyMode.
    ValueError
        ssl_check_hostname is True while ssl_cert_reqs is ssl.CERT_NONE or not given, ssl_ecdh_curve names an
        unknown curve, or ssl_keyfile or ssl_password is given without ssl_certfile.
    ssl.SSLError
        No cipher of ssl_ciphers can be used, or a certificate or key file isn't valid.
    OSError
        The file of ssl_ca_certs, ssl_certfile or ssl_keyfile can't be read.
    """
    # Allows TLS 1.2 and 1.3; the devices speak 1.2
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ssl_options: dict[str, Any] = {}

    _apply_ciphers(context, ssl_options, kwargs)
    ca_cert_path = _option(kwargs, "ssl_ca_cert_path")
    if ca_cert_path is not None:
        ssl_options["ca_cert_path"] = ca_cert_path
        context.load_verify_locations(capath=ca_cert_path)
    _apply_ecdh_curve(context, ssl_options, kwargs)
    ca_certs = _option(kwargs, "ssl_ca_certs")
    if ca_certs is not None:
        ssl_options["ca_certs"] = ca_certs
        context.load_verify_locations(cafile=ca_certs)
    _load_client_certificate(context, ssl_options, kwargs)
    _apply_checks(context, ssl_options, kwargs)

    given_context = _option(kwargs, "ssl_context")
    ssl_options["context"] = context if given_context is None else given_context
    return (context, ssl_options)


def _try_connect_websocket(
    host: str, *, use_https: bool, try_count: int, port: int | None = None, ssl_options: dict[str, Any] | None = None
) -> Connection:
    """
    Opens a WebSocket connection to the device, over HTTPS with the TLS settings of ssl_options, in up to try_count
    attempts with a second's pause after a failed one. Sets its timeout to WS_DEFAULT_TIMEOUT seconds.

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
    ssl_options : dict[str, Any] | None
        The ssl_options _setup_ssl() returns, used with use_https.

    Returns
    -------
    Connection
        The open connection.

    Raises
    ------
    CommunicationError
        No attempt opened a connection.
    """
    logger.debug(f"Attempting WebSocket connection to {host}")
    ws: Connection | None = None
    last_error: Exception | None = None
    for attempt in range(try_count):
        logger.debug(f"{host} WebSocket connection attempt {attempt + 1}/{try_count}")
        try:
            ws = connect_device(host, use_https=use_https, ssl_options=ssl_options if use_https else None, port=port)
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


def _parse_version(text: str) -> Version | None:
    """Returns the first major.minor.patch in a firmware version string, None when it has none."""
    match = VERSION.search(text)
    if match is None:
        return None
    return int(match.group(1)), int(match.group(2)), int(match.group(3))


def _read_version(
    connection: Connection, hello_response: dict[str, Any], host: str, request_id: int
) -> tuple[Version, int]:
    """
    Returns the device's firmware version and the id of the next request: the version of the HELO message, and when
    that has none, the one system/info gives, which takes two request ids.
    """
    try:
        hello_version: str = hello_response["data"]["device"]["fwVersion"]
    except KeyError:
        logger.debug("Version not found in HELO message, fetching from system/info instead")
        system_info = ws_api.device_init_request(connection, request_id, "SUBSCRIBE", host, "system/info")
        version = _parse_version(system_info["data"]["fwVersion"])
        if version is None:
            logger.warning(
                f"WebSocket on {host} is connected but version couldn't be verified, defaulting to 5beta firmware"
            )
            version = BETA_VERSION
        # The SUBSCRIBE and its UNSUBSCRIBE
        return version, request_id + 2
    version = _parse_version(hello_version)
    return (FALLBACK_VERSION if version is None else version), request_id


def _connect_and_log_in(
    host: str, username: str, password: str, *, use_https: bool, port: int | None, options: dict[str, Any]
) -> _Session | None:
    """
    Opens a WebSocket connection to the device, logs in and reads its firmware version. options are initialize_esp()'s
    keyword arguments.

    Returns
    -------
    _Session | None
        The logged-in connection. None when the connection or the login failed for any reason but refused
        credentials: the device is then taken for firmware 4.x. A connection that was opened is closed, so the
        device doesn't keep a session for it.

    Raises
    ------
    AuthError
        The device refused the credentials: it does have the WebSocket API, so there is no fallback to older firmware.
    TypeError, ValueError, ssl.SSLError, OSError
        An ssl_* option can't be used, as _setup_ssl() raises it.
    """
    # A device known to answer over WebSocket (ws_expected, after a firmware update) gets more attempts
    expected = "ws_expected" in options and bool(options["ws_expected"])
    try_count = CONNECT_ATTEMPTS_EXPECTED if expected else CONNECT_ATTEMPTS
    # Built over HTTP as well, so the device object has them when network.set_server_settings() switches it to HTTPS.
    # Before the try: options that can't be used are the caller's to hear of, not a failed connection.
    ssl_options = _setup_ssl(**options)[1]
    connection: Connection | None = None
    try:
        connection = _try_connect_websocket(
            host, use_https=use_https, try_count=try_count, port=port, ssl_options=ssl_options
        )
        request_id = 0
        hello_response = ws_api.device_init_request(connection, request_id, "HELO", host)
        request_id += 1
        ws_api.device_init_login(
            connection,
            request_id,
            hello_response["data"]["localTimestamp"],
            hello_response["data"]["publicKey"],
            username,
            password,
            host,
        )
        request_id += 1
        version, request_id = _read_version(connection, hello_response, host, request_id)
    except AuthError:
        ws_api.close_connection(connection)
        raise
    except Exception:
        ws_api.close_connection(connection, graceful=False)
        return None
    return _Session(connection, request_id, hello_response, version, ssl_options)


def _http_device_class(major: int) -> "HttpDeviceClass | None":
    """Returns the device class for a firmware served over the HTTP JSON API, None for another major version."""
    if major == ESP200_MAJOR:
        from .esp_200_device import ESP200Device

        return ESP200Device
    if major == ESP300_MAJOR:
        from .esp_300_device import ESP300Device

        return ESP300Device
    if major == ESP400_MAJOR:
        from .esp_400_device import ESP400Device

        return ESP400Device
    return None


def _ws_device_class(version: Version) -> "WsDeviceClass":
    """Returns the device class for firmware 5.1 or a later 5.x."""
    release = version[:2]
    if release >= FIRST_540:
        from .esp_540_device import ESP540Device

        return ESP540Device
    if release == FIRST_530:
        from .esp_530_device import ESP530Device

        return ESP530Device
    if release == FIRST_520:
        from .esp_520_device import ESP520Device

        return ESP520Device
    from .esp_500_device import ESP500Device

    return ESP500Device


def _ws_device(session: _Session, arguments: "DeviceArguments", flags: DeviceFlags, port: int | None) -> NETIODevice:
    """
    Returns the device object for firmware 5.x, on the session's connection. Firmware 5.0 gets ESP5BetaDevice, which
    opens a connection of its own, so the session's is closed first.

    A device object that fails to initialize didn't take the connection over: it is closed, so the device doesn't
    keep a session for it, and the error is raised again.
    """
    connection: Connection | None = session.connection
    try:
        if session.version[:2] < FIRST_500:
            from .esp_5beta_device import ESP5BetaDevice

            ws_api.close_connection(connection)
            connection = None
            return ESP5BetaDevice(*arguments, **flags)
        device_class = _ws_device_class(session.version)
        return device_class(
            *arguments,
            **flags,
            ws_connection=connection,
            ws_req_id=session.request_id,
            is_ws_auth=True,
            ws_helo_data=session.hello_response,
            device_version=session.version,
            ssl_options=session.ssl_options,
            port=port,
        )
    except BaseException:
        ws_api.close_connection(connection, graceful=False)
        raise


def initialize_esp(
    host: str,
    username: str,
    password: str,
    *,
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
    TypeError, ValueError, ssl.SSLError, OSError
        An ssl_* option can't be used, as _setup_ssl() raises it. Nothing is sent.
    """
    if netio_manager is None:
        raise InvalidParameterValueError

    arguments: DeviceArguments = (host, username, password, "", "")
    flags: DeviceFlags = {"keep_alive": keep_alive, "netio_manager": netio_manager, "use_https": use_https}
    session = _connect_and_log_in(host, username, password, use_https=use_https, port=port, options=kwargs)
    version = FALLBACK_VERSION if session is None else session.version
    http_class = _http_device_class(version[0])
    if http_class is not None:
        return http_class(
            *arguments, keep_alive=keep_alive, netio_manager=netio_manager, use_https=use_https, port=port
        )
    if session is None or version[0] != WS_MAJOR:
        raise InvalidParameterValueError(f"There is no firmware with major version {version[0]} supported")
    return _ws_device(session, arguments, flags, port)
