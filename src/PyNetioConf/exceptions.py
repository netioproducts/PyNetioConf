"""
The exceptions of PyNetioConf.
"""


class NetioException(Exception):
    """The base class of PyNetioConf's exceptions. Some methods raise built-in ones too, such as NotImplementedError."""

    pass


class ElementAlreadyExists(NetioException):
    """Raised when an element to create, such as a user, rule or schedule, already exists."""

    pass


class ProtocolNotEnabled(NetioException):
    """Raised when a method needs something the device doesn't have enabled: a protocol, or NBUS as master."""

    pass


class CommunicationError(NetioException):
    """
    Raised when the communication with the device fails: it can't be reached, doesn't reply in time or as expected, or
    doesn't reach the state a method waits for, such as being back after a restart. `error` is the text of the error
    behind it, empty without one.
    """

    def __init__(self, message: str, error: str = ""):
        super().__init__(message)
        self.error = error


class DeviceError(NetioException):
    """
    Raised when the device answers a request with an error (`"status": "ERROR"`). `code` is the device's error code,
    such as `TopicNotFonud` (the device's spelling) or `MissingParameter`, `message` the text it sent with it, `host`
    the device's address, `ws_type` the request's type and `topic` its topic, None without one.
    """

    def __init__(self, host: str, ws_type: str, topic: str | None, code: str, message: str = ""):
        description = f"Device {host} answered {ws_type} {topic or '(no topic)'} with {code}"
        super().__init__(f"{description}: {message}" if message else description)
        self.host = host
        self.ws_type = ws_type
        self.topic = topic
        self.code = code
        self.message = message


class UnauthorizedError(DeviceError, PermissionError):
    """Raised when the device refuses a request as `Unauthorized`: the user lacks the privilege for it."""

    pass


class AuthError(NetioException):
    """
    Raised when firmware 5.x refuses a login, with the error code the device sent. Firmware 2.x to 4.x raise
    CommunicationError instead.
    """

    pass


class FeatureNotSupported(NetioException):
    """
    Raised when the device or its firmware doesn't have the feature. A feature the firmware has but the library doesn't
    implement for it raises NotImplementedError.
    """

    pass


class FirmwareVersionNotSupported(NetioException):
    """
    Signals a firmware version the library doesn't support. PyNetioConf doesn't raise it: NetioManager.init_device()
    raises InvalidParameterValueError for one.
    """

    pass


class DeviceNotYetSupported(NetioException):
    """Signals a device the library doesn't support yet. PyNetioConf doesn't raise it."""

    pass


class InvalidSocketIndex(NetioException):
    """Raised for an output or input id the device doesn't have."""

    pass


class ElementNotFound(NetioException):
    """Raised when looking for an element that doesn't exist on the device."""

    pass


class InvalidParameterValueError(NetioException):
    """
    Raised for an argument the library refuses: of the wrong type, out of the range the device takes, or not in the
    form it needs. NetioManager.init_device() also raises it for a firmware major version the library doesn't support.
    """

    pass
