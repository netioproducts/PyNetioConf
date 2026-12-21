"""
Constants of PyNetioConf: its timings, the limits of what the device takes, and the choices the setters take. Times
are in seconds unless a comment says otherwise.
"""

from enum import IntEnum, StrEnum

# Timings and timeouts
WS_EXECUTION_DELAY = 0.03  # The pause after every request: the device needs one between requests
# Factors on WS_EXECUTION_DELAY and UPLOAD_CHUNK_PAUSE: on Wi-Fi, over HTTPS, and per smoothed latency above a threshold
WIFI_DELAY_FACTOR = 1.5
HTTPS_DELAY_FACTOR = 1.75
LATENCY_DELAY_STEPS = ((0.075, 1.15), (0.250, 1.15))  # (seconds, factor), each step on top of the ones below it
WS_DEFAULT_TIMEOUT = 60  # How long a request waits for the device's reply
WS_RECONNECT_TIMEOUT = 60  # How long a request keeps reconnecting after the connection dropped, e.g. during a restart
WS_RECONNECT_INTERVAL = 10  # Minimum time between the starts of two reconnects

CLOUD_DEFAULT_CONNECTION_WAIT = 10  # How long protocols.cloud.set_state(True) waits after enabling NETIO Cloud
# How long protocols.cloud.register() and protocols.cloud.set_on_premise() wait after their request
CLOUD_ACTION_COMMUNICATION_DELAY = 3
# protocols.cloud.remove(): the device asks NETIO Cloud to remove it, and reads as not registered once the Cloud answers
CLOUD_NOT_ADDED = "NOT ADDED"  # The email the Cloud state reads for a device that isn't registered
CLOUD_REMOVE_TIMEOUT = 30  # How long protocols.cloud.remove() waits for the device to read as not registered
CLOUD_REMOVE_INTERVAL = 1  # Time between two reads of the Cloud state while waiting

# system.reset(): the device restarts about 3 s after the request, a busy one later, and is reachable again about 10 s
# after that
SYSTEM_RESET_TIMEOUT = 60  # How long system.reset() waits for the device to come back

# system.load_defaults(): the device writes the default configuration for about 10 s and restarts. About 10 s after
# that boot it has a network address, marks itself installed and restarts once more, about 30 s after the request
# Wait before the first login: 5.1.3 writes its default files for 20 s before it restarts
LOAD_DEFAULTS_GRACE_PERIOD = 25
LOAD_DEFAULTS_RETRY_INTERVAL = 2  # Time between two login attempts while the device restarts
LOAD_DEFAULTS_SETTLE_UPTIME = 40  # An installed device up this long has had its restart after installing
LOAD_DEFAULTS_TIMEOUT = 180  # How long system.load_defaults() waits for the device to come back

# Credentials of the only user a device has after loading the default configuration
DEFAULT_USERNAME = "admin"
DEFAULT_PASSWORD = "admin"

# The device confirms a created or deleted user before users/list shows the change
USER_LIST_SYNC_TIMEOUT = 3  # How long users.create() and users.remove() wait for users/list to show the change
USER_LIST_SYNC_INTERVAL = 0.5  # Time between two checks of users/list while waiting

# firmware.get_updates(): the device asks the update server, which takes a few seconds, and locks system/lock
# meanwhile. It unlocks when the request ends and rebuilds fwupdate/list about 0.4 s later
FIRMWARE_LIST_TIMEOUT = 60  # How long firmware.get_updates() waits for the update server's answer
FIRMWARE_LIST_INTERVAL = 0.2  # Time between two reads of system/lock or fwupdate/list while waiting
FIRMWARE_LIST_SETTLE = 2  # How long the list has to stay unchanged after the unlock to count as the same answer
FIRMWARE_LIST_LOCK_TIMEOUT = 5  # How long the device may take to lock system/lock for the check; 0.1 to 0.5 s seen
# system/lock is followed by its events. Without one for this long it is read, for an event that didn't come
SYSTEM_LOCK_EVENT_WAIT = 5
FIRMWARE_LIST_CACHE_TIME = 120  # How long firmware.get_updates() reuses its last answer instead of checking again

# firmware.update_online(): the device downloads the firmware, restarts and boots it. A failed download restarts it as
# well, and the device may try again
ONLINE_UPDATE_START_TIMEOUT = 10  # How long the device may take to lock system/lock for the update
ONLINE_UPDATE_TIMEOUT = 900  # How long firmware.update_online() waits for the device to run the new firmware
ONLINE_UPDATE_INTERVAL = 5  # Time between two reads of the uptime while waiting
ONLINE_UPDATE_ATTEMPTS = 3  # The most attempts the device makes at the download
ONLINE_UPDATE_RETRY_WAIT = 60  # How long a device back from a failed attempt may take to start the next one
ONLINE_UPDATE_RETRY_INTERVAL = 1  # Time between two reads of system/lock while waiting for the next attempt

# network.set_server_settings(): a change of the web server settings restarts the device about 3 s after the request,
# and it is reachable again about 10 s after that
WEB_SERVER_RESTART_TIMEOUT = 60  # How long network.set_server_settings() waits for the device to come back
WEB_SERVER_RESTART_INTERVAL = 2  # Time between two login attempts while the device restarts
PORT_MAX = 65535  # The highest TCP port

# Uploads. After a firmware update or a configuration import the device restarts, sometimes before it replies
UPLOAD_CHUNK_TIMEOUT = 30  # How long a chunk waits for its reply
UPLOAD_CHUNK_PAUSE = 0.1  # Time between two chunks
UPLOAD_RESTART_REPLY_TIMEOUT = 30  # How long the upload before a restart waits for its reply, then takes the restart
CONFIG_IMPORT_RESTART_TIMEOUT = 90  # How long system.import_config() waits for the device to come back
FIRMWARE_UPLOAD_RESTART_TIMEOUT = 180  # How long firmware.update() waits after the upload for the device to come back

# The reset delay and power-up interval of outputs and output groups, in milliseconds
OUTPUT_RESET_DELAY_MIN = 100
OUTPUT_POWER_UP_INTERVAL_MIN = 0
OUTPUT_DELAY_MAX = 4294967295  # The web interface allows 4294967296 too, which the device doesn't take
OUTPUT_GROUP_COUNT = 4  # Firmware 5.4.0+ has the output groups 1 to 4; nothing creates or deletes one

# Rules, PABs, watchdogs and schedules (5.x): the limits the firmware takes, and the config keys without which the
# firmware drops a watchdog or PAB or a rule never acts
BLOCK_NAME_MAX = 15  # Bytes as UTF-8
BLOCK_CONFIG_MAX = 1024  # Bytes of the config as JSON
RULE_CONFIG_REQUIRED = ("conditions", "actions")
WATCHDOG_CONFIG_REQUIRED = ("target", "pingInterval", "maxTimeouts", "timeToReboot", "maxRestarts")
PAB_CONFIG_REQUIRED: dict[str, tuple[str, ...]] = {
    "RANGE": ("source", "lowerBound", "upperBound", "timeHysteresis"),
    "ZONES": ("source", "thresholds", "timeHysteresis"),
    "DAYLIGHT": (),  # The firmware's own location stands in for a missing latitude or longitude
}
SCHEDULE_DAYS = ("mon", "tue", "wed", "thu", "fri", "sat", "sun")
SCHEDULE_FROM_MAX = 86399  # Seconds since midnight
SCHEDULE_TO_MAX = 86400
SCHEDULE_ID_MAX = 4294967295  # The largest scheduleId firmware 5.4.0 takes
# A create waits this long before it reads the new element, for the device to settle after it
BLOCK_CREATE_SETTLE = 1.0
# A concession to the firmware, to go once it is fixed: it doesn't handle a read while it removes an element, so a
# delete waits this long before it reads the list
BLOCK_DELETE_SETTLE = 2.0
BLOCK_LISTED_TIMEOUT = 5  # How long a create or delete waits for the device's list to show the change
BLOCK_LISTED_INTERVAL = 0.2  # Time between two reads of the list while waiting

# MQTT config, what the firmware takes (5.x)
MQTT_BROKER_REQUIRED = ("url", "port", "type", "username", "password", "protocol")
MQTT_PROTOCOLS = ("mqtt", "mqtts")
MQTT_CLIENT_ID_MAX = 31  # Characters, before the variables in it are expanded
MQTT_CONFIG_MAX = 8192  # Bytes of the config as JSON, the limit of protocols/mqtt/config
MQTT_EVENT_TYPES = ("timer", "change", "delta")
MQTT_TIMER_PERIOD_MIN = 5  # Seconds
MQTT_APPLY_TIMEOUT = 5  # How long protocols.mqtt.set_state() waits for the device to apply an enabled config
MQTT_APPLY_INTERVAL = 0.5  # Time between two reads of protocols/info while waiting
MQTT_LOG_TYPES = ("MQTT", "Variable parser")  # The log entries that say why a config wasn't applied

# Key and certificate uploads for HTTPS and MQTT (5.x): PEM files
PEM_FILE_MAX = 8192  # Bytes, the web interface's limit; the firmware has none
PEM_CERTIFICATE = ("CERTIFICATE",)  # The PEM blocks a certificate file holds
PEM_PRIVATE_KEY = ("PRIVATE KEY", "EC PRIVATE KEY", "RSA PRIVATE KEY")  # The unencrypted keys the firmware reads
PEM_KEY_EXTRAS = ("EC PARAMETERS",)  # Blocks a key file may hold besides its key

# system.set_settings(): the firmware's limits
DEVICE_NAME_MAX = 64  # Characters of the device name
RESTART_PERIOD_MIN = 10  # Minutes of the periodic restart's period
RESTART_PERIOD_MAX = 4294967295  # Minutes

# system.set_datetime(): the time zones firmware 5.x has, in its order, and its limits
TIMEZONES = (
    "Pacific/Kwajalein",
    "Pacific/Midway",
    "Pacific/Honolulu",
    "America/Anchorage",
    "America/Los_Angeles",
    "America/Denver",
    "America/Chicago",
    "America/New_York",
    "America/Caracas",
    "America/La_Paz",
    "America/St_Johns",
    "America/Argentina/Buenos_Aires",
    "Atlantic/South_Georgia",
    "Atlantic/Azores",
    "Europe/London",
    "Europe/Prague",
    "Europe/Athens",
    "Europe/Kaliningrad",
    "Europe/Moscow",
    "Asia/Tehran",
    "Asia/Tbilisi",
    "Asia/Kabul",
    "Asia/Karachi",
    "Asia/Kolkata",
    "Asia/Kathmandu",
    "Asia/Dhaka",
    "Indian/Cocos",
    "Asia/Bangkok",
    "Asia/Hong_Kong",
    "Asia/Tokyo",
    "Australia/Adelaide",
    "Asia/Vladivostok",
    "Australia/Lord_Howe",
    "Asia/Magadan",
    "Pacific/Norfolk",
    "Pacific/Auckland",
    "Pacific/Chatham",
    "Pacific/Fakaofo",
    "Pacific/Kiritimati",
)
TIMEZONES_SINCE_5_3 = ("Pacific/Tarawa",)  # Added by firmware 5.3.0
NTP_SERVER_MAX = 128  # Characters of the NTP server
DEVICE_TIME_MAX = 4294967295  # The latest time the device takes, its local time in seconds since the epoch

# NBUS discover, firmware 5.4.0+
# How long nbus.discover() waits by default for the devices found to report. The device saves the line once they
# have, or after 30 s
NBUS_DISCOVER_TIMEOUT = 35
# Wait before the first read of the devices found: past the call of the devices with NBUS disabled, about 2.6 s, and
# the start of the discover that follows it
NBUS_DISCOVER_CALL = 5
# Seconds after the request until which a client listed Offline may be one the call took off the line: the call takes
# 10 s at most, then the discover
NBUS_DISCOVER_CALL_LIMIT = 12
NBUS_DISCOVER_SEARCH = 2  # Wait after the last read within NBUS_DISCOVER_CALL_LIMIT that found a client Offline
NBUS_DISCOVER_INTERVAL = 1  # Time between two reads of nbus/devices while waiting
NBUS_DISCOVER_SAVE = 1  # Time for the device to save the line once the devices have reported
NBUS_GROUP_SETTLE = 2  # How long nbus.set_device_group() waits for the outputs' groups to follow the device's answer
NBUS_GROUP_INTERVAL = 0.2  # Time between two reads of the outputs' groups while waiting
# Seconds nbus.detect_hardware() waits for the answer: the device answers the request at once and stores the result
# about 3 s later
NBUS_HWDETECT_WAIT = 4

# WebSocket 5.0.0+ communication constants
DEFAULT_REQUEST_QUEUE_LEN = 256  # Replies kept per device, the oldest dropped first
DEFAULT_KEEP_ALIVE_QUEUE_LEN = 64  # PONG replies kept per device, the oldest dropped first
EVENT_QUEUE_LEN = 1024  # Events kept per device, the oldest dropped first


# The choices of the setters, which take the plain strings as well: the members are strings.
class OutputAction(StrEnum):
    """
    What outputs.set_action() does to an output, and outputs.groups.set_action() to an output group. The values are
    the requests firmware 5.x takes. The short actions last the reset delay, set with outputs.set_reset_delay() or
    outputs.groups.set().
    """

    ON = "on"
    OFF = "off"
    SHORT_ON = "son"  # On for the reset delay, then off
    SHORT_OFF = "soff"  # Off for the reset delay, then on
    TOGGLE = "toggle"


class OutputPowerUpState(StrEnum):
    """
    The state an output takes when the device powers up after a power loss, outputs.set_power_up_state(). A restart of
    the device keeps the outputs as they are.
    """

    ON = "on"
    OFF = "off"
    LAST = "last"  # The state before the power loss


class TemperatureUnit(StrEnum):
    """
    The unit an input reports its temperature in (temperatureUnit in inputs.get_data()), set with
    inputs.set_temperature_unit().
    """

    CELSIUS = "C"
    FAHRENHEIT = "F"


class NbusRole(StrEnum):
    """A device's role on its NBUS line, nbus.set_settings(). The master has its clients' outputs and inputs."""

    MASTER = "master"
    SLAVE = "slave"


class NetworkMode(StrEnum):
    """How network.set_ethernet_settings() gets the device's address."""

    DHCP = "dhcp"
    STATIC = "static"


class PushProtocol(StrEnum):
    """The format of the Netio Push messages, protocols.push.set_state() takes the lower case names as well."""

    JSON = "JSON"
    XML = "XML"


class ProtocolId(IntEnum):
    """The ids of the M2M protocols, as protocols.get_active() and protocols.get_supported() list them."""

    XML = 103
    JSON = 104
    URL = 105
    TELNET = 106
    MODBUS = 107
    MQTT = 108
    PUSH = 109
    SNMP = 110


class SnmpSecurityLevel(StrEnum):
    """The SNMP v3 security level, protocols.snmp.set_v3_state()."""

    AUTH_PRIV = "authPriv"  # Authentication and encryption
    AUTH_NO_PRIV = "authNoPriv"  # Authentication only
    NO_AUTH_NO_PRIV = "noAuthNoPriv"  # Neither


class SnmpAuthProtocol(StrEnum):
    """The SNMP v3 authentication algorithm, protocols.snmp.set_v3_state()."""

    MD5 = "MD5"
    SHA = "SHA"


class SnmpPrivProtocol(StrEnum):
    """The SNMP v3 encryption algorithm, protocols.snmp.set_v3_state()."""

    AES = "AES"
    DES = "DES"


# Privileges a user can have on 5.0.0+ firmware, the device expects every one of them in a user's config
USER_PRIVILEGES = (
    "can_alter_rules",
    "can_alter_settings",
    "can_alter_users",
    "can_login",
    "can_control_outputs",
    "can_alter_outputs",
    "can_view_settings",
    "can_alter_devices",
    "can_view_history",
    "can_control_user_buttons",
    "can_browse_logs",
    "can_use_tunnels",
)
