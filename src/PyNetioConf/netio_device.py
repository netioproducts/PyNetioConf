"""
Module containing the base class for all NETIO devices. This module is not meant to be used directly, but rather
extended by the device-specific classes.
"""

import io
import logging
import os
import threading
from abc import ABC, abstractmethod
from collections import deque
from functools import cached_property
from typing import TYPE_CHECKING, Any, Optional
from xml.etree.ElementTree import Element

from .constants import (
    EVENT_QUEUE_LEN,
    NBUS_DISCOVER_TIMEOUT,
    NbusRole,
    NetworkMode,
    OutputAction,
    OutputPowerUpState,
    PushProtocol,
    SnmpAuthProtocol,
    SnmpPrivProtocol,
    SnmpSecurityLevel,
    TemperatureUnit,
)
from .groups import (
    Firmware,
    Inputs,
    Measurement,
    Nbus,
    Network,
    Outputs,
    Pabs,
    Protocols,
    Rules,
    Schedules,
    System,
    Users,
    Watchdogs,
)
from .latency import LatencyStats

if TYPE_CHECKING:
    from .ESPCore.ws_api import Event
    from .ESPCore.ws_transport import Connection
    from .NetioManager import NetioManager


class NETIODevice(ABC):
    """
    A base class for Netio devices using the ESP platform.

    When making changes to class init or structure the following needs to be updated in accordance:
        2.x.x-4.x.x share init class due to API similarities
        5.beta has own init (deprecated in PyNetioConf 0.2+)
        5.0.0 has it's own init
        5.2.0 has it's own init
    """

    # Every device class sets it in its __init__
    logger: logging.Logger
    # The port the device object connects on, None for the scheme's own one, 80 or 443
    port: int | None = None

    def __init__(
        self,
        host: str,
        username: str,
        password: str,
        sn_number: str,
        hostname: str,
        keep_alive: bool = True,
        netio_manager: Optional["NetioManager"] = None,
        use_https: bool = False,
        **kwargs: Any,
    ) -> None:
        self.host = host
        self.port = kwargs.get("port")
        self.username = username
        self.password = password
        self.sn_number = sn_number
        self.hostname = hostname
        self.session_id = ""
        self.supported_features: dict[str, Any] = dict()
        self.output_count = 0
        # The inputs the device has, 0 on firmware older than 5.x
        self.input_count = 0
        self.user_permissions: list[str] = list()
        self._keep_alive_flag = keep_alive
        self._ka_thread: threading.Timer | None = None
        self.ws: Connection | None = None
        self.ws_req_id = 0
        self.use_https = use_https
        self._request_queue: deque[dict[str, Any]] = deque()
        self._pong_queue: deque[dict[str, Any]] = deque()
        # Held for a whole request on the WebSocket connection, by whichever thread makes it
        self._ws_lock = threading.RLock()
        # What the device sent unasked, the newest last; _event_condition guards it and is notified
        # with every event
        self._event_queue: deque[Event] = deque(maxlen=EVENT_QUEUE_LEN)
        self._events_dropped = 0
        self._event_condition = threading.Condition()
        # The topics held by ws_api._raw_request() with SUBSCRIBE on the present connection
        self._subscriptions: set[str] = set()
        self._latency = LatencyStats()
        # Whether the device reaches the network over Wi-Fi, which lengthens the request delay
        self._on_wifi = False
        self._delay_factor = 1.0
        self.version = (0, 0, 0)
        if use_https:
            from urllib3 import disable_warnings
            from urllib3.exceptions import InsecureRequestWarning

            disable_warnings(category=InsecureRequestWarning)

        # Keep an instace of NetioManager for updating device classes during
        # firmware updates.
        self.netio_manager = netio_manager

    # region Groups
    # The methods below, grouped: device.outputs.set(1, True) is device.set_output(1, True). groups.py has the table.
    @cached_property
    def outputs(self) -> Outputs:
        """Output control, output configuration and, under `groups`, the output groups."""
        return Outputs(self)

    @cached_property
    def inputs(self) -> Inputs:
        """The inputs."""
        return Inputs(self)

    @cached_property
    def measurement(self) -> Measurement:
        """The device's measurement and the consumption counters."""
        return Measurement(self)

    @cached_property
    def nbus(self) -> Nbus:
        """The NBUS line."""
        return Nbus(self)

    @cached_property
    def rules(self) -> Rules:
        """The rules."""
        return Rules(self)

    @cached_property
    def watchdogs(self) -> Watchdogs:
        """The watchdogs."""
        return Watchdogs(self)

    @cached_property
    def pabs(self) -> Pabs:
        """The PABs."""
        return Pabs(self)

    @cached_property
    def schedules(self) -> Schedules:
        """The schedules."""
        return Schedules(self)

    @cached_property
    def users(self) -> Users:
        """The users and their privileges."""
        return Users(self)

    @cached_property
    def network(self) -> Network:
        """Ethernet, Wi-Fi, the device's servers and the HTTPS certificate."""
        return Network(self)

    @cached_property
    def system(self) -> System:
        """The device itself: versions, settings, time, restart, configuration files and the log."""
        return System(self)

    @cached_property
    def firmware(self) -> Firmware:
        """Firmware updates."""
        return Firmware(self)

    @cached_property
    def protocols(self) -> Protocols:
        """The M2M protocols, each under its own name."""
        return Protocols(self)

    # endregion

    # region Session
    @abstractmethod
    def login(self, username: str, password: str, logout: bool = False) -> str:
        """
        Login to the device, generating a session ID to be used for the requests across the session.

        After a successful login the device object keeps username and password, which change_password() and the
        logins after a dropped connection use. When the user is a different one than before, user_permissions is
        read again for the new user.

        Parameters
        ----------
        username: str
        password: str
        logout: bool
            Log out of the current session before logging into a new one.
        Returns
        -------
            Session ID of the new session.
        """
        pass

    @abstractmethod
    def logout(self) -> None:
        """
        Log out of the device, ending the session. On 5.x firmware this closes the WebSocket connection, so the device
        frees the session at once, and stops the keep-alive. A request sent after logging out logs in again.
        """
        pass

    @abstractmethod
    def ping(self) -> bool:
        """
        Ping the device to see if it is accessible.

        Returns
        -------
            True if the device is online, False if not.
        """
        pass

    # endregion

    # region Device Information
    @abstractmethod
    def get_version(self) -> str:
        """
        Get the version information of the device.

        Returns
        -------
            The device version as string.
        """
        pass

    @abstractmethod
    def get_version_detailed(self) -> str:
        """
        Get the detailed version information of the device.

        Returns
        -------
            JSON of the recived data.
        """
        pass

    @abstractmethod
    def get_features(self) -> dict[str, Any]:
        """
        Get the features of the device.

        Returns
        -------
            JSON of the recived data.
        """
        pass

    # endregion

    # region Sockets
    # region Socket Control
    @abstractmethod
    def get_output_state(self, output_id: int) -> bool:
        """
        Get the output state of the device.
        Parameters
        ----------
        output_id : int
            The id of the output.

        Returns
        -------
            A boolean indicating if the output is on.

        Raises
        ------
        InvalidSocketIndex
            The device has no output with this id.
        """
        pass

    @abstractmethod
    def set_output(self, output_id: int, state: bool) -> None:
        """
        Set a state of an output given its ID and the desired state.

        Parameters
        ----------
        output_id: int
            The number of the output.
        state: bool
            The state you want to put the device into.
        Returns
        -------
            Dict object of the api request's response.
        """
        pass

    @abstractmethod
    def set_outputs_unified(self, state: bool) -> None:
        """
        Set all outputs to the same state, on an NBUS master its clients' outputs too.

        Parameters
        ----------
        state: bool
            The state you want to put the device into.
        """
        pass

    @abstractmethod
    def set_output_action(self, output_id: int, action: OutputAction) -> None:
        """
        Controls an output: switches it on or off, toggles it, or switches it for its reset delay (short on, short off).
        set_output, reset_output, short_on_output and toggle_output do the same for one action each.

        Parameters
        ----------
        output_id: int
            The number of the output.
        action: OutputAction
            What to do, OutputAction.ON, OFF, SHORT_ON, SHORT_OFF or TOGGLE. The short actions last the output's reset
            delay (resetDelay in get_output_data(), set with set_output_reset_delay()).

        Raises
        ------
        InvalidParameterValueError
            The action isn't an OutputAction.
        """
        pass

    @abstractmethod
    def reset_output(self, output_id: int) -> None:
        """
        Resets the output: switches it off for its reset delay, then on again (short off).

        Parameters
        ----------
        output_id: int
            The number of the output.
        """
        pass

    @abstractmethod
    def short_on_output(self, output_id: int) -> None:
        """
        Switches the output on for its reset delay, then off again (short on).

        Parameters
        ----------
        output_id: int
            The number of the output.
        """
        pass

    @abstractmethod
    def toggle_output(self, output_id: int) -> None:
        """
        Switches the output to the opposite state.

        Parameters
        ----------
        output_id: int
            The number of the output.
        """
        pass

    @abstractmethod
    def set_output_reset_delay(self, output_id: int, reset_delay: int) -> None:
        """
        Sets how long reset_output and short_on_output keep the output switched (resetDelay in get_output_data()).

        Parameters
        ----------
        output_id: int
            The number of the output.
        reset_delay: int
            The delay in milliseconds, 100 to 4294967295.

        Raises
        ------
        InvalidParameterValueError
            The delay isn't a whole number in that range.
        """
        pass

    @abstractmethod
    def set_output_power_up_state(self, output_id: int, state: OutputPowerUpState) -> None:
        """
        Sets the state the output takes when the device powers up after a power loss (default in get_output_data()). A
        restart of the device keeps the outputs as they are.

        Parameters
        ----------
        output_id: int
            The number of the output.
        state: OutputPowerUpState
            OutputPowerUpState.ON, OFF or LAST, the state before the power loss.

        Raises
        ------
        InvalidParameterValueError
            The state isn't an OutputPowerUpState.
        """
        pass

    @abstractmethod
    def set_output_power_up_interval(self, output_id: int, power_up_interval: int) -> None:
        """
        Sets the output's power-up interval (powerUpInterval in get_output_data(), "Output PowerUp interval" on the web
        interface).

        Parameters
        ----------
        output_id: int
            The number of the output.
        power_up_interval: int
            The interval in milliseconds, 0 to 4294967295.

        Raises
        ------
        InvalidParameterValueError
            The interval isn't a whole number in that range.
        """
        pass

    @abstractmethod
    def rename_output(self, output_id: int, output_name: str) -> None:
        """
        Rename the output given its ID.

        Parameters
        ----------
        output_id: int
            The number of the output.
        output_name
            The desired name of the output.

        Raises
        ------
        InvalidParameterValueError
            The name isn't a string.
        """
        pass

    @abstractmethod
    def set_output_schedule(self, output_id: int, schedule_id: int, enabled: bool | None = None) -> None:
        """
        Activate or deactivate a specific schedule on a given output provided the schedule's ID.

        Parameters
        ----------
        output_id: int
            The number of the output.
        schedule_id: int
            The ID of the schedule.
        enabled: bool | None
            Whether the schedule should be enabled. If None, keeps the current state on the device.

        Returns
        -------
            None
        """
        pass

    @abstractmethod
    def get_output_schedule(self, output_id: int) -> dict[str, Any]:
        """
        Gets the schedule id and its state based on the output ID.

        Parameters
        ----------
        output_id : int
            The number of the output.

        Returns
        -------
            The schedule id, and it's state in {"id": x, "on": True/False} format.
        """
        pass

    @abstractmethod
    def get_output_schedule_id(self, output_id: int) -> int:
        """
        Gets the ID of the schedule currently set on the output given its ID.

        Parameters
        ----------
        output_id : int
            The number of the output.

        Returns
        -------
            An integer representing the schedule ID.
        """
        pass

    @abstractmethod
    def set_output_schedule_state(self, output_id: int, schedule_enabled: bool) -> None:
        """
        Enables or disables the currently set schedule on an output.

        Parameters
        ----------
        output_id : int
            The number of the output.
        schedule_enabled : bool
            Whether the schedule should be enabled.

        Returns
        -------
        """
        pass

    @abstractmethod
    def set_output_schedule_by_name(self, output_id: int, schedule_name: str, enabled: bool | None = None) -> None:
        """
        Activate or deactivate a specific schedule on a given output provided the schedule's name. If the schedule
        with such name isn't available raises ElementNotFound.

        Parameters
        ----------
        output_id : int
            The number of the output.
        schedule_name : str
            The name of the schedule.
        enabled : bool | None
            Whether the schedule should be enabled. If None, keeps the current state on the device.

        Returns
        -------
        """
        pass

    # endregion

    # region Socket Information

    @abstractmethod
    def get_output_data(self, output_id: int) -> dict[str, Any]:
        """
        Produces all relevant information about the output given its ID.

        Parameters
        ----------
        output_id: int
            The id of the output.

        Returns
        -------
            Dict of all the available output information and their current values.
        """
        pass

    @abstractmethod
    def get_outputs_data(self) -> list[dict[str, Any]]:
        """
        Produces a list of all the outputs on the device and relevant information about it. The information might
        differ between device types.

        Returns
        -------
        List containing a list of all the outputs on the device and any relevant information the device keeps
        about these outputs.
        """
        pass

    @abstractmethod
    def get_output_states(self) -> list[tuple[int, bool]]:
        """
        Generates a list of the socket states currently on the device.

        Returns
        -------
            A list containing the on/off values for all the available socket ids.
        """
        pass

    # endregion

    # region Output Groups
    # Firmware 5.4.0 and newer. Experimental until 5.4.0 is released: the methods may change or go with it.

    @abstractmethod
    def get_output_groups(self) -> list[dict[str, Any]]:
        """
        Lists the output groups. The device has OUTPUT_GROUP_COUNT groups, 1 to OUTPUT_GROUP_COUNT; nothing creates or
        deletes one. Experimental: output groups came with firmware 5.4.0, which isn't released yet.

        Returns
        -------
        One dict per group: id, name, outputs, a list of {"id": <output id>, "powerUpInterval": <milliseconds>}, and
        the group's schedule as scheduleId (0 for none), scheduleName and scheduleOn.

        Raises
        ------
        FeatureNotSupported
            The firmware is older than 5.4.0.
        """
        pass

    @abstractmethod
    def get_output_group(self, group_id: int) -> dict[str, Any]:
        """
        Gets an output group's settings. Experimental: output groups came with firmware 5.4.0, which isn't released
        yet.

        Parameters
        ----------
        group_id: int
            The group, 1 to OUTPUT_GROUP_COUNT.

        Returns
        -------
        name, powerUpState (on, off or last), resetDelay (how long the group's short actions last, in milliseconds),
        outputs, a list of {"id": <output id>, "powerUpInterval": <milliseconds>}, and the group's schedule as
        scheduleId (0 for none) and isScheduleActive.

        Raises
        ------
        InvalidParameterValueError
            The group id is outside 1 to OUTPUT_GROUP_COUNT.
        FeatureNotSupported
            The firmware is older than 5.4.0.
        """
        pass

    @abstractmethod
    def set_output_group(
        self,
        group_id: int,
        name: str | None = None,
        power_up_state: OutputPowerUpState | None = None,
        reset_delay: int | None = None,
        outputs: dict[int, int] | None = None,
    ) -> None:
        """
        Changes an output group's settings. None keeps the value the device has. Experimental: output groups came
        with firmware 5.4.0, which isn't released yet.

        Parameters
        ----------
        group_id: int
            The group, 1 to OUTPUT_GROUP_COUNT.
        name: str | None
            The group's name.
        power_up_state: OutputPowerUpState | None
            OutputPowerUpState.ON, OFF or LAST. Separate from the outputs' own power-up states.
        reset_delay: int | None
            How long the group's short actions last, in milliseconds, OUTPUT_RESET_DELAY_MIN to OUTPUT_DELAY_MAX.
            Separate from the outputs' own reset delays.
        outputs: dict[int, int] | None
            Outputs to put into the group, each with its power-up interval in milliseconds, 0 to OUTPUT_DELAY_MAX.
            Each moves in from the group it was in and gets that interval (powerUpInterval in get_output_data()).
            Outputs left out stay in the group; an output leaves with set_output_group_id(output_id, 0).

        Raises
        ------
        InvalidParameterValueError
            The group id is outside 1 to OUTPUT_GROUP_COUNT, the name isn't a string, the state isn't an
            OutputPowerUpState, or the reset delay or an interval isn't a whole number in range.
        InvalidSocketIndex
            An output id the device doesn't have.
        FeatureNotSupported
            The firmware is older than 5.4.0.
        """
        pass

    @abstractmethod
    def set_output_group_id(self, output_id: int, group_id: int) -> None:
        """
        Puts an output into a group, or takes it out of every group with 0 (groupId in get_output_data()). Its
        power-up interval stays. Experimental: output groups came with firmware 5.4.0, which isn't released yet.

        Parameters
        ----------
        output_id: int
            The number of the output.
        group_id: int
            The group, 1 to OUTPUT_GROUP_COUNT, or 0 for no group.

        Raises
        ------
        InvalidParameterValueError
            The group id is outside 0 to OUTPUT_GROUP_COUNT.
        FeatureNotSupported
            The firmware is older than 5.4.0.
        """
        pass

    @abstractmethod
    def set_output_group_action(self, group_id: int, action: OutputAction) -> None:
        """
        Switches an output group's outputs. OFF and SHORT_OFF switch them at once; ON and SHORT_ON switch them one
        after another, each at its power-up interval after the request. The short actions last the group's reset
        delay from the request, then SHORT_ON switches the outputs off at once and SHORT_OFF on at their intervals
        again. TOGGLE isn't taken for a group. Experimental: output groups came with firmware 5.4.0, which isn't
        released yet.

        Parameters
        ----------
        group_id: int
            The group, 1 to OUTPUT_GROUP_COUNT.
        action: OutputAction
            OutputAction.ON, OFF, SHORT_ON or SHORT_OFF.

        Raises
        ------
        InvalidParameterValueError
            The group id is outside 1 to OUTPUT_GROUP_COUNT, or the action isn't one of those four.
        FeatureNotSupported
            The firmware is older than 5.4.0.
        """
        pass

    @abstractmethod
    def switch_output_group(self, group_id: int, state: bool) -> None:
        """
        Switches an output group on or off: set_output_group_action() with ON or OFF. Experimental: output groups
        came with firmware 5.4.0, which isn't released yet.

        Parameters
        ----------
        group_id: int
            The group, 1 to OUTPUT_GROUP_COUNT.
        state: bool
            True for on, False for off.

        Raises
        ------
        InvalidParameterValueError
            The group id is outside 1 to OUTPUT_GROUP_COUNT.
        FeatureNotSupported
            The firmware is older than 5.4.0.
        """
        pass

    @abstractmethod
    def set_output_group_schedule(self, group_id: int, schedule_id: int, enabled: bool | None = None) -> None:
        """
        Sets an output group's schedule, which switches the group's outputs while it runs. The outputs' own schedules
        are off while it does, and come back when it stops. Experimental: output groups came with firmware 5.4.0, which
        isn't released yet.

        Parameters
        ----------
        group_id: int
            The group, 1 to OUTPUT_GROUP_COUNT.
        schedule_id: int
            The ID of the schedule, 0 for none.
        enabled: bool | None
            Whether the schedule runs. If None, keeps the current state on the device.

        Raises
        ------
        InvalidParameterValueError
            The group id is outside 1 to OUTPUT_GROUP_COUNT, the schedule id isn't a whole number from 0 to
            SCHEDULE_ID_MAX, or enabled isn't a bool.
        FeatureNotSupported
            The firmware is older than 5.4.0.
        """
        pass

    @abstractmethod
    def set_output_group_schedule_by_name(self, group_id: int, schedule_name: str, enabled: bool | None = None) -> None:
        """
        Sets an output group's schedule by the schedule's name: set_output_group_schedule() with its ID. Experimental:
        output groups came with firmware 5.4.0, which isn't released yet.

        Parameters
        ----------
        group_id: int
            The group, 1 to OUTPUT_GROUP_COUNT.
        schedule_name: str
            The name of the schedule.
        enabled: bool | None
            Whether the schedule runs. If None, keeps the current state on the device.

        Raises
        ------
        InvalidParameterValueError
            The group id is outside 1 to OUTPUT_GROUP_COUNT, or enabled isn't a bool.
        ElementNotFound
            The device has no schedule of that name.
        FeatureNotSupported
            The firmware is older than 5.4.0.
        """
        pass

    # endregion

    # endregion

    # region NBUS
    # Firmware 5.4.0 and newer, on devices made with NBUS. Experimental until 5.4.0 is released: the methods may change
    # or go with it. A master lists its clients' outputs and inputs after its own, and the output and input methods
    # take their ids; output_count and input_count stay the device's own.

    @abstractmethod
    def has_nbus(self) -> bool:
        """
        Whether the device has NBUS: firmware 5.4.0 or newer, and a device made with it. Experimental: NBUS came with
        firmware 5.4.0, which isn't released yet.
        """
        pass

    @abstractmethod
    def get_nbus_settings(self) -> dict[str, Any]:
        """
        Gets the NBUS settings. Experimental: NBUS came with firmware 5.4.0, which isn't released yet.

        Returns
        -------
        enabled, nbusRole (master or slave) and maxOutputCount, which the device sets to 48 at every boot.

        Raises
        ------
        FeatureNotSupported
            The firmware is older than 5.4.0, or the device has no NBUS.
        """
        pass

    @abstractmethod
    def set_nbus_settings(self, enabled: bool | None = None, role: NbusRole | None = None) -> None:
        """
        Enables or disables NBUS and sets the device's role on the line. None keeps the value the device has. Every
        call restarts the device's NBUS, which applies the role, and saves the settings, without restarting the device.
        Enabled, the line runs at full speed; disabled, the device only listens for an installation, and a master
        drops the requests to its clients' outputs until it restarts. Experimental: NBUS came with firmware 5.4.0,
        which isn't released yet.

        Parameters
        ----------
        enabled: bool | None
            True to enable NBUS.
        role: NbusRole | None
            NbusRole.MASTER or SLAVE. A discover makes the devices it finds slaves itself.

        Raises
        ------
        InvalidParameterValueError
            enabled isn't a bool, or the role isn't an NbusRole.
        FeatureNotSupported
            The firmware is older than 5.4.0, or the device has no NBUS.
        """
        pass

    @abstractmethod
    def discover_nbus_devices(self, timeout: float = NBUS_DISCOVER_TIMEOUT) -> list[dict[str, Any]]:
        """
        Searches the line for devices, adds the new ones to the device list with their outputs and inputs, and waits
        until they have reported them. Every device found saves itself as an enabled slave of this master, so don't
        discover on a line with devices that aren't to be its clients. A master searches at full speed and finds only
        devices with NBUS enabled: set a line up by enabling each client as a slave, then this device as a master, and
        discover a few seconds later; one sent right after enabling found nothing. A listed device that doesn't answer
        stays listed as Offline without its outputs and inputs; the
        first new device takes its place and its output ids. Requests to the clients' outputs are dropped while the
        search runs. Experimental: NBUS came with firmware 5.4.0, which isn't released yet.

        Parameters
        ----------
        timeout: float
            Seconds to wait for the devices found to report their outputs. The device saves the line when they have,
            or after 30 s. A device still without outputs then is logged as a warning.

        Returns
        -------
        The device list, as get_nbus_devices() gives it.

        Raises
        ------
        InvalidParameterValueError
            The timeout isn't a number of seconds.
        ProtocolNotEnabled
            NBUS isn't enabled on the device as master. A discover from a slave would take the line over.
        FeatureNotSupported
            The firmware is older than 5.4.0, or the device has no NBUS.
        """
        pass

    @abstractmethod
    def get_nbus_devices(self) -> list[dict[str, Any]]:
        """
        Lists the master's clients in line order, without the master. Experimental: NBUS came with firmware 5.4.0,
        which isn't released yet.

        Returns
        -------
        One dict per client: deviceSN (its MAC, 12 lower-case hex digits), deviceName, brandModel, nbusRole, fwVersion,
        status (Online or Offline), outputFrom and outputTo (the master's ids of its outputs, 0 without outputs), and
        outputs, a list of {"id": <the client's own output number>, "name": <the master's name for it>}. Until a
        client has reported, deviceName reads "name" and fwVersion "fwVersion". A slave, or a device without NBUS,
        lists nothing.

        Raises
        ------
        FeatureNotSupported
            The firmware is older than 5.4.0.
        """
        pass

    @abstractmethod
    def delete_nbus_device(self, device_sn: str) -> None:
        """
        Removes a client from the master's list, with its outputs and inputs, and moves the outputs of the clients
        behind it up. The client isn't told and stays a slave, so a later discover adds it back. Experimental: NBUS
        came with firmware 5.4.0, which isn't released yet.

        Parameters
        ----------
        device_sn: str
            The client's deviceSN, its MAC, with or without separators.

        Raises
        ------
        InvalidParameterValueError
            device_sn isn't a string.
        ElementNotFound
            The master doesn't list the device.
        FeatureNotSupported
            The firmware is older than 5.4.0.
        """
        pass

    @abstractmethod
    def locate_nbus_device(self, device_sn: str) -> None:
        """
        Makes a client's LED blink for 60 seconds. Experimental: NBUS came with firmware 5.4.0, which isn't released
        yet.

        Parameters
        ----------
        device_sn: str
            The client's deviceSN, its MAC, with or without separators.

        Raises
        ------
        InvalidParameterValueError
            device_sn isn't a string.
        ElementNotFound
            The master doesn't list the device.
        FeatureNotSupported
            The firmware is older than 5.4.0.
        """
        pass

    @abstractmethod
    def set_nbus_device_order(self, device_sns: list[str]) -> None:
        """
        Puts the clients in a new order. Their outputs move with them and get new ids, keeping their names, groups,
        schedules and delays; rules, PABs, watchdogs and the inputs don't follow. Experimental: NBUS came with firmware
        5.4.0, which isn't released yet.

        Parameters
        ----------
        device_sns: list[str]
            Every client's deviceSN once, in the new order.

        Raises
        ------
        InvalidParameterValueError
            device_sns isn't a list of strings naming every client once.
        ElementNotFound
            The master doesn't list one of the devices.
        FeatureNotSupported
            The firmware is older than 5.4.0.
        """
        pass

    @abstractmethod
    def set_nbus_device_group(self, device_sn: str, group_id: int) -> None:
        """
        Puts every output of a client into an output group of the master, or takes them out of every group with 0
        (groupId in get_output_data()). The client's own groups stay. Experimental: NBUS came with firmware 5.4.0,
        which isn't released yet.

        Parameters
        ----------
        device_sn: str
            The client's deviceSN, its MAC, with or without separators.
        group_id: int
            The group, 1 to OUTPUT_GROUP_COUNT, or 0 for no group.

        Raises
        ------
        InvalidParameterValueError
            device_sn isn't a string, or the group id is outside 0 to OUTPUT_GROUP_COUNT.
        ElementNotFound
            The master doesn't list the device.
        DeviceError
            With the code `ConfigNotApplied`: the device answered OK and an output of the client isn't in the group.
        FeatureNotSupported
            The firmware is older than 5.4.0.
        """
        pass

    @abstractmethod
    def get_nbus_mapping(self) -> list[dict[str, Any]]:
        """
        Maps the master's outputs to its clients'. Experimental: NBUS came with firmware 5.4.0, which isn't released
        yet.

        Returns
        -------
        One dict per output of the master: id, and slaveId, deviceName and deviceSN of the client it belongs to, which
        are 0, None and None for the master's own outputs. Empty on a device without NBUS.

        Raises
        ------
        FeatureNotSupported
            The firmware is older than 5.4.0.
        """
        pass

    # endregion

    # region Device Configuration

    # region Network
    @abstractmethod
    def get_wifi_settings(self) -> dict[str, Any]:
        """
        Produces all relevant information about the Wi-Fi settings on the device.

        Returns
        -------
            Dict of all the available Wi-Fi settings and their current values.
        """
        pass

    @abstractmethod
    def set_wifi_settings(self, ssid: str, password: str) -> None:
        """
        Connects the device to a specified Wi-Fi network provided the SSID and password.

        Parameters
        ----------
        ssid: str
            The name of the network to connect to, this can be a hidden network.
        password: str
            Password of the target network.

        Returns
        -------
            True if the device accepted the new settings, False if the network could not be set.
        """
        pass

    @abstractmethod
    def set_wifi_static_address(
        self,
        address: str | None = None,
        net_mask: str | None = None,
        gateway: str | None = None,
        dns_server: str | None = None,
        hostname: str | None = None,
    ) -> None:
        """
        Sets the device static address on the currently connected Wi-Fi network. Any argument left as None keeps
        the value currently configured on the device. When the device is currently using DHCP, address, net_mask
        and gateway are required.

        Parameters
        ----------
        address: str | None
            The IPv4 address the device should use.
        net_mask: str | None
            The network mask for the subnet.
        gateway: str | None
            Gateway IPv4 for the device.
        dns_server: str | None
            The DNS server the device will use for domain resolution.
        hostname: str | None
            The hostname of the device. The device will appear on the network under this name.
            Note: on 5.0.0+ firmware the hostname is taken from the device name, so this argument is ignored and a
            warning is logged. Use rename_device to change it.

        Returns
        -------
            Bool signalizing the success of the device settings.
        """
        pass

    # endregion

    @abstractmethod
    def import_config(self, file: str | os.PathLike[str] | io.BufferedIOBase | io.TextIOBase, **kwargs: Any) -> None:
        """
        Import configuration to the device from a JSON file. On 5.x the device restarts with it, and the method logs in
        again once it is back, over HTTPS or HTTP and on the port the configuration sets the web server to.

        Parameters
        ----------
        file : str | os.PathLike[str] | io.BufferedIOBase | io.TextIOBase
            The path of the JSON configuration, or the configuration as a file opened in binary or text mode.
        **kwargs
            On 5.x: username and password to log in with afterwards, for a configuration with other credentials.
            login=False returns without logging in.

        Raises
        ------
        CommunicationError
            The device wasn't back within CONFIG_IMPORT_RESTART_TIMEOUT seconds (5.x).
        FeatureNotSupported
            On firmware 5.0.x and 5.1.x over HTTPS, which take the upload over HTTP only. Nothing is sent.
        """
        pass

    @abstractmethod
    def export_config(self, save_file: str | None = None) -> dict[str, Any]:
        """
        Export the device's configuration to a JSON file.

        Parameters
        ----------
        save_file: str
            The path to the file you want to save the configuration to. Default is None, which returns the JSON,
             but doesn't save a file.
        Returns
        -------
            The JSON configuration in the firmware's own export form, which import_config() takes back:
            {"config": {<group>: ...}} on 5.1.x, {<group>: {<group>: ...}} on 5.2.x and newer.
        """
        pass

    @abstractmethod
    def update_firmware(self, file: str | os.PathLike[str] | io.BufferedIOBase) -> "NETIODevice":
        """
        Upload a firmware file to the device and begin the upgrade. Note this locks the device out for a time.

        Parameters
        ----------
        file : str | os.PathLike[str] | io.BufferedIOBase
            The path of the firmware package, or the package as a file opened in binary mode.

        Returns
        -------
            The device object for the updated firmware. NetioManager creates it anew, and it can be of another class
            than this one, so use it in place of this object.

        Raises
        ------
        CommunicationError
            The device refused the upload, or didn't restart within FIRMWARE_UPLOAD_RESTART_TIMEOUT seconds after it
            (5.x).
        FeatureNotSupported
            On firmware 5.0.x and 5.1.x over HTTPS, which take the upload over HTTP only. Nothing is sent.
        """
        pass

    @abstractmethod
    def rename_device(self, device_name: str) -> None:
        """
            Rename the device to the provided name, requried to be administrator to change settings.

        Parameters
        ----------
        device_name
            The desired name of the device

        Returns
        -------
            None
        """
        pass

    @abstractmethod
    def set_system_settings(
        self,
        device_name: str | None = None,
        port: int | None = None,
        periodic_restart: bool | None = None,
        restart_period: int | None = None,
        syslog_enable: bool | None = None,
        syslog_server: str | None = None,
        syslog_port: int | None = None,
    ) -> None:
        """
        Sets the system settings on device given the provided parameters. Any argument left as None keeps the
        value currently configured on the device.
        Parameters
        ----------
        device_name : str
            The desired name of the device, 1 to 64 characters on 5.x firmware.
        port : int
            The port on which the device communication will run.
            Note: on 5.0.0+ firmware the port is set with set_server_settings, so this argument is ignored and a
            warning is logged.
        periodic_restart : bool
            Toggle for the periodic restart feature.
        restart_period : int
            The period at which the device will restart, in minutes, 10 to 4294967295 on 5.x firmware. Can be changed
            regardless of periodic restart being toggled on or off.
        syslog_enable : bool
            Toggle for sending the device's log to a syslog server. On 5.x firmware a syslog change is stored at once
            but takes effect only after a restart.
        syslog_server : str
            The address of the syslog server: an IPv4 address, or empty, on 5.x firmware, which takes no hostname.
        syslog_port : int
            The UDP port of the syslog server, 1 to 65535.

        Raises
        ------
        InvalidParameterValueError
            A value is of the wrong type or outside these limits (5.x firmware). Nothing is read or sent.
        """
        pass

    @abstractmethod
    def get_system_settings(self) -> dict[str, Any]:
        """
        Gets the system settings on the device: the device name, the periodic restart and the syslog settings, the
        ones set_system_settings() changes.

        Returns
        -------
            The system settings in the device's own form, on 5.x firmware the fields of system/config.
        """
        pass

    @abstractmethod
    def get_system_info(self) -> dict[str, Any]:
        """
        Gets the system info on the device.

        Returns
        -------
            System info on the device in JSON format.
        """
        pass

    @abstractmethod
    def get_uptime(self) -> int:
        """
        Gets the device's current uptime in seconds.

        Returns
        -------
            An integer representing the uptime in seconds.
        """
        pass

    @abstractmethod
    def reset_power_consumption_counters(self) -> None:
        """
        Resets the power consumption counters on the device for all metered outputs. An NBUS master's clients' outputs
        are left out: the firmware can't reset their counters from the master.

        Returns
        -------
        """
        pass

    @abstractmethod
    def reset_output_consumption_counter(self, output_id: int) -> None:
        """
        Resets power consumption counters for a specific output by its ID.

        Parameters
        ----------
        output_id : int
            The number of the output to reset counters for.
        """
        pass

    @abstractmethod
    def reset_global_consumption_counter(self) -> None:
        """
        Resets the consumption counter of all outputs together (energy and reverseEnergy in get_global_measurement()).
        The outputs' own counters stay, reset_power_consumption_counters() resets those.
        """
        pass

    @abstractmethod
    def set_periodic_restart(self, enable: bool | None = None, restart_period: int | None = None) -> None:
        """
        Sets the periodic restart feature toggle and optionally changes the restart period.
        Parameters
        ----------
        enable : bool
            Should the restart feature be enabled. If None, keeps the value currently set on the device.
        restart_period : int
            Time in minutes for the periodic restart feature.

        Returns
        -------

        """
        pass

    @abstractmethod
    def locate(self) -> None:
        """
        Blinks the LED on the device for a period of time.

        Raises
        ------
        FeatureNotSupported
            On firmware 5.1.x, which can't be told to blink over the WebSocket API. That came with 5.2.0.
        """
        pass

    # endregion

    # region User Management
    @abstractmethod
    def get_current_user(self) -> dict[str, Any]:
        """
        Gets the logged-in user that corresponds to the session id used in this request.

        Returns
        -------
        JSON containing the current user information.
        """
        pass

    @abstractmethod
    def get_users(self) -> dict[str, Any]:
        """
        Gets the users on the device.

        Returns
        -------
            A dictionary keyed by username. On 5.x firmware the values only hold the name, use
            get_user_privileges() for a user's privileges.
        """
        pass

    @abstractmethod
    def get_user_privileges(self, username: str) -> list[str]:
        """
        Gets a list of privileges for the specified user.

        Parameters
        ----------
        username : str
            The username of the user. Usernames can be found by get_current_user() or get_users().

        Returns
        -------
            A list of string priviledges associated with the specified user.

        Raises
        ------
        ElementNotFound
            The user doesn't exist on the device.
        """
        pass

    @abstractmethod
    def change_password(self, new_password: str) -> None:
        """
        Changes the password of the logged-in user, and the password the device object uses to log in again
        after a dropped connection. On 5.x firmware the user needs the can_alter_users privilege.

        Parameters
        ----------
        new_password: str
            The desired password for the account.
        """
        pass

    @abstractmethod
    def change_user_password(self, username: str, old_password: str, new_password: str) -> None:
        """
        Changes the password of a user. Requires the can_alter_users privilege. When the user is the logged-in one,
        the password the device object uses to log in again is changed as well.

        Parameters
        ----------
        username: str
            The username of the account you want to change the password for.
        old_password: str
            The current password of the account. Firmware 2.x-4.x needs it, 5.x firmware doesn't ask for it and it
            is not used there.
        new_password: str
            The desired password for the account.

        Raises
        ------
        ElementNotFound
            The user doesn't exist on the device (5.x firmware).
        """
        pass

    @abstractmethod
    def create_user(self, username: str, password: str, privileges: list[str] | None = None) -> None:
        """
        Creates a new user on the device with the given parameters.

        Parameters
        ----------
        username : str
            The username of the account you want to create.
        password : str
            The password for the account.
        privileges : List[str]
            The privileges of the new user. None or an empty list gives the user only can_login.
            On 5.x firmware the possible privileges are the ones in constants.USER_PRIVILEGES: "can_alter_rules",
            "can_alter_settings", "can_alter_users", "can_login", "can_control_outputs", "can_alter_outputs",
            "can_view_settings", "can_alter_devices", "can_view_history", "can_control_user_buttons",
            "can_browse_logs" and "can_use_tunnels". On firmware 2.x-4.x the library accepts the same ones without
            can_alter_devices, can_view_history and can_control_user_buttons.

        Raises
        ------
        InvalidParameterValueError
            A privilege is not one of the possible ones (5.x firmware, 2.x-4.x raise ValueError).
        ElementAlreadyExists
            A user with this username already exists (5.x firmware).
        """
        pass

    @abstractmethod
    def remove_user(self, username: str) -> None:
        """
        Removes the specified user, requires your account to have a privilege to edit users.

        Parameters
        ----------
        username : str
            The username of the account you want to remove.

        Raises
        ------
        ElementNotFound
            The user doesn't exist on the device (5.x firmware).
        """
        pass

    @abstractmethod
    def set_user_privileges(self, username: str, privileges: list[str]) -> None:
        """
        Replaces the privileges of an existing user. Requires the can_alter_users privilege.

        Parameters
        ----------
        username : str
            The username of the account whose privileges you want to change.
        privileges : List[str]
            The complete new list of privileges, see create_user() for the possible ones. Privileges that are not
            in the list are taken away, so an empty list leaves the user without any, including can_login.

        Raises
        ------
        InvalidParameterValueError
            A privilege is not one of the possible ones.
        ElementNotFound
            The user doesn't exist on the device.
        """
        pass

    @abstractmethod
    def set_user_privilege(self, username: str, privilege: str, state: bool) -> None:
        """
        Grants or takes away one privilege of an existing user and leaves the others as they are. Requires the
        can_alter_users privilege.

        Parameters
        ----------
        username : str
            The username of the account whose privilege you want to change.
        privilege : str
            The privilege to change, see create_user() for the possible ones.
        state : bool
            True grants the privilege, False takes it away.

        Raises
        ------
        InvalidParameterValueError
            The privilege is not one of the possible ones.
        ElementNotFound
            The user doesn't exist on the device.
        """
        pass

    # endregion

    # region Protocols

    @abstractmethod
    def get_active_protocols(self) -> list[int]:
        """
        Produces a list of the currently active protocols.

        Returns
        -------
            List of IDs of the currently active protocols. Can be None if there is no enabled protocol.
        """
        pass

    @abstractmethod
    def get_supported_protocols(self) -> list[int]:
        """
        Produces a list of all the protocols supported by the current device, also contains relevant information about
        those protocols.

        Returns
        -------
        List containing a list of all the protocols available on the device and relevant information, such as the
        enabled protocols and setting details.
        """
        pass

    # region NETIO Cloud

    @abstractmethod
    def set_cloud_state(self, state: bool) -> None:
        """
        Set the cloud state of the device.

        Parameters
        ----------
        state: bool
            The desired state of the cloud connection.

        Returns
        -------
            None
        """
        pass

    @abstractmethod
    def get_cloud_state(self) -> dict[str, Any]:
        """
        Get the cloud state of the device.

        Returns
        -------
            Dict object of the api request's response.
        """
        pass

    @abstractmethod
    def set_on_premise(self, url: str) -> None:
        """
        Set the on-premise server of the device.

        Parameters
        ----------
        url: str
            The URL of the on-premise server.

        Returns
        -------
            None
        """
        pass

    @abstractmethod
    def register_to_cloud(self, token: str) -> None:
        """
        Register the device to the cloud using the provided token.

        Parameters
        ----------
        token: str
            The token for the device.

        Returns
        -------
            None
        """
        pass

    @abstractmethod
    def remove_from_cloud(self) -> None:
        """
        Remove the device from NETIO Cloud, as the web interface's "Remove device" button does.

        NETIO Cloud has to be enabled: a disabled one answers the request without removing anything. Returns once the
        device reads as not registered, at once for a device that isn't.

        Raises
        ------
        CommunicationError
            The device still reads as registered CLOUD_REMOVE_TIMEOUT seconds after the request.
        """
        pass

    # endregion

    # region URLAPI
    @abstractmethod
    def get_urlapi_state(self) -> dict[str, Any]:
        """
        Get the URL API state of the device.

        Returns
        -------
            JSON object containing the URL API information.
        """
        pass

    @abstractmethod
    def set_urlapi_state(
        self,
        protocol_enabled: bool | None = None,
        write_enable: bool | None = None,
        write_password: str | None = None,
    ) -> None:
        """
        Configures the URL API protocol with the provided parameters. Any argument left as None keeps the value
        currently configured on the device.

        Parameters
        ----------
        protocol_enabled: bool | None
            Toggle of the enabled protocol. Not that if any other protocols are enabled, this one is to take precedence.
        write_enable: bool | None
            Enable Write portion of the API. URLAPI doesn't have a read-only part such as JSON or XML.
        write_password: str | None
            The password for the Write portion of the API.
        """
        pass

    # endregion

    # region Modbus
    @abstractmethod
    def get_modbus_state(self) -> dict[str, Any]:
        """
        Get the Modbus M2M API state of the device.

        Returns
        -------
            JSON object containing the Modbus M2M API information.
        """
        pass

    @abstractmethod
    def set_modbus_state(
        self,
        protocol_enabled: bool | None = None,
        port: int | None = None,
        ip_filter_enabled: bool | None = None,
        ip_from: str | None = None,
        ip_to: str | None = None,
    ) -> None:
        """
        Configures the modbus M2M protocol with the provided parameters. Any argument left as None keeps the value
        currently configured on the device.

        Parameters
        ----------
        protocol_enabled: bool
            Toggle of the enabled protocol. Not that if any other protocols are enabled, this one is to take precedence.
        port: int
            The port the protocol will be listening on.
        ip_filter_enabled: bool
            Toggle of the IP filter. If enabled, only the IP addresses in the range will be able to access the protocol.
        ip_from: str
            The start of the IP range.
        ip_to: str
            The end of the IP range.
        """
        pass

    # endregion

    # region MQTT

    @abstractmethod
    def upload_mqtt_client_key(self, key: str) -> None:
        """
        Upload a MQTT client private key to the device. On 5.x firmware raises InvalidParameterValueError, before
        anything is sent, unless it is one unencrypted private key as PEM of at most 8192 bytes.

        Parameters
        ----------
        key: str
            The private key to upload to the device, as PEM text.
        """
        pass

    @abstractmethod
    def upload_mqtt_client_certificate(self, cert: str) -> None:
        """
        Uploads the MQTT client certificate to the device. On 5.x firmware raises InvalidParameterValueError,
        before anything is sent, unless it is a certificate as PEM of at most 8192 bytes.

        Parameters
        ----------
        cert: str
            The client certificate to upload to the device, as PEM text.
        """
        pass

    @abstractmethod
    def upload_mqtt_ca_certificate(self, ca: str) -> None:
        """
        Uploads the root CA certificate to the device. On 5.x firmware raises InvalidParameterValueError, before
        anything is sent, unless it is PEM text with one or more certificates of at most 8192 bytes together.

        Parameters
        ----------
        ca: str
            The root CA certificate to upload, as PEM text.
        """
        pass

    @abstractmethod
    def get_mqttflex_state(self) -> dict[str, Any]:
        """
        Gets the state of the MQTT Flex protocol currently set on the device.

        Returns
        -------
            A dict with `enable` and `config`, the MQTT configuration as a dict.

        Raises
        ------
        CommunicationError
            The device returned a configuration that isn't JSON.
        """
        pass

    @abstractmethod
    def set_mqttflex_state(self, state: bool | None = None, config: dict[str, Any] | None = None) -> None:
        """
        Sets the state and if provided configuration of the MQTT Flex protocol.

        Enables or disables the protocol based on the state given. If a state is
        given, but not configuration is given, the method will only apply changes
        to the state and keep the configuration that is present on device.

        Parameters
        ----------
        state: bool | None
            A boolean to determine if the protocol should be enabled or disabled. If None, keeps the state that is
            present on device.
        config: dict
            A dict object containing the desired MQTT configuration to upload to the device.

        Raises
        ------
        InvalidParameterValueError
            The configuration is one the firmware doesn't apply or handle, such as a missing `broker` key, an event
            without `type` or a subscribe entry without `action`, or it is longer than 8192 bytes as JSON. Nothing is
            sent.
        DeviceError
            With the code `ConfigNotApplied`: the device answered OK and doesn't hold the configuration that was sent,
            or it stored the configuration, and MQTT is enabled but not running. The message says which, with the
            reason from the device's log when the user may read it.
        CommunicationError
            The device didn't answer, or the connection dropped after the request went out, which usually means the
            device restarted on it. The request isn't sent a second time.
        """
        pass

    # endregion

    # region JSON
    @abstractmethod
    def get_json_api_state(self) -> dict[str, Any]:
        """
        Get the JSON M2M API state of the device.

        Returns
        -------
            JSON object containing the JSON API information.
        """
        pass

    @abstractmethod
    def set_json_api_state(
        self,
        protocol_enabled: bool | None = None,
        read_enable: bool | None = None,
        write_enable: bool | None = None,
        read_auth: tuple[str, str] | None = None,
        write_auth: tuple[str, str] | None = None,
    ) -> None:
        """
        Function for configuring the JSON M2M on the device. Any argument left as None keeps the value currently
        configured on the device.

        Parameters
        ----------
        protocol_enabled: bool
            Toggle of the enabled protocol. Not that if any other protocols are enabled, this one is to take precedence.
        read_enable: bool
            Enable Read-Only portion of the API. This uses a different authentication from the Read-Write permissions.
        write_enable: bool
            Enable Read-Write portion of the API. Can be enabled regardless of Read-Only.
        read_auth: tuple[str, str]
            A tuple of the authentication pair for the Read-Only portion of the API. This does not have to be same as
            the write_auth.
        write_auth: tuple[str, str]
            A tuple of the authentication pair for the Read-Write portion of the API. This does not have to be same as
            the read_auth.

        Returns
        -------
            Bool representing the success of the operation.
        """
        pass

    @abstractmethod
    def get_json(self, json_auth: tuple[str, str]) -> dict[str, Any]:
        """
        Gets the JSON information from the device. This contains full information about the device.

        Parameters
        ----------
        json_auth: tuple
            Authentication pair tuple

        Returns
        -------
            JSON containing the device information and related values.
        """
        pass

    # endregion

    @abstractmethod
    def get_netio_push_api_state(self) -> dict[str, Any]:
        """
        Gets the state and settings of the M2M Netio Push protocol currently set on the device.

        Returns
        -------

        """
        pass

    @abstractmethod
    def set_netio_push_api_state(
        self,
        protocol_enabled: bool | None = None,
        url: str | None = None,
        push_protocol: PushProtocol | str | None = None,
        delta: int | None = None,
        period: int | None = None,
    ) -> None:
        """
        Sets the state and settings of the M2M Netio Push protocol currently set on the device.

        Parameters
        ----------
        protocol_enabled : bool
            Whether the protocol should be enabled or disabled. If None, keeps the setting already set on the device.
        url : str
            On what URL should the protocol push its messages. If None, keeps the setting already set on the device.
        push_protocol : PushProtocol | str
            Which format should the push protocol use, PushProtocol.JSON or XML, or the name in lower or upper case.
            If None, the format is not sent and the device keeps its current one.
        delta : int
            The current delta for auto push. If None, keeps the setting already set on the device.
        period : int
            Push period in seconds. If None, keeps the setting already set on the device.

        Returns
        -------

        """
        pass

    @abstractmethod
    def get_snmp_api_state(self) -> dict[str, Any]:
        """
        Gets the state and settings of the M2M SNMP protocol currently set on the device.

        Returns
        -------

        """

    @abstractmethod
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
        # TODO: Finish SNMP before 0.1.0
        pass

    @abstractmethod
    def set_snmp_v1_2_api_state(
        self,
        protocol_enabled: bool | None = None,
        location: str | None = None,
        community_read: str | None = None,
        community_write: str | None = None,
    ) -> None:
        """
        Sets the state and settings of the M2M SNMP v1,2c protocol currently set on the device. Enabling this,
        disables the v3 version of SNMP if it's active. Disabling SNMP requires a device restart.
        Parameters
        ----------
        protocol_enabled : bool
            Whether the protocol should be enabled or disabled. If disabling the protocol the device will restart.
            If None, keeps the setting already set on the device.
        location : str
            The location of the SNMP v1,2c protocol to set on the device. If None, keeps the setting already set on the
            device.
        community_read : str
            The community read of the SNMP v1,2c protocol to set on the device. If None, keeps the setting already set
            on the device.
        community_write : str
            The community write of the SNMP v1,2c protocol to set on the device. If None, keeps the setting already set
            on the device.

        Returns
        -------

        """

    @abstractmethod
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
        """
        Sets the state and settings of the M2M SNMP v3 protocol currently set on the device. Enabling this will
        disable the v1,2c version of the protocol if it's active. Disabling SNMP requires a device restart.
        Parameters
        ----------
        protocol_enabled : bool
            Whether the protocol should be enabled or disabled. If disabling the protocol, the device will restart.
            If None, keeps the setting already set on the device.
        location : str
            The location of the SNMP v3 protocol, if None, keeps the setting already set on the device.
        security_name : str
            The security name of the SNMP v3 protocol, if None, keeps the setting already set on the device.
        security_level : SnmpSecurityLevel | str
            The security level of the SNMP v3, SnmpSecurityLevel.AUTH_PRIV, AUTH_NO_PRIV or NO_AUTH_NO_PRIV
            ("authPriv", "authNoPriv" or "noAuthNoPriv"), if None, keeps the setting already set on the device.
        auth_protocol : SnmpAuthProtocol | str
            The authentication protocol of the SNMP v3, SnmpAuthProtocol.MD5 or SHA, if None, keeps the setting
            already set on the device. If the security level is "noAuthNoPriv" this setting will not be set.
        auth_key : str
            The authentication key of the SNMP v3, if None, keeps the setting already set on the device. If the security
            level is "noAuthNoPriv" this setting will not be set.
        priv_protocol : SnmpPrivProtocol | str
            The private protocol of the SNMP v3, SnmpPrivProtocol.AES or DES, if None, keeps the setting already
            set on the device. If the security level is "noAuthNoPriv" or "authNoPriv" this setting will not be set.
        priv_key : str
            The private key of the SNMP v3, if None, keeps the setting already set on the device. If the security
            level is "noAuthNoPriv" or "authNoPriv" this setting will not be set.

        Returns
        -------
        """

    @abstractmethod
    def netio_push_api_push_now(self) -> None:
        """
        Manually use the push protocol if enabled.

        Raises
        ------
        FeatureNotSupported
            On firmware 5.1.0 and newer, which can't push on demand. It pushes on its period and when the current
            changes.
        """
        pass

    @abstractmethod
    def get_telnet_api_state(self) -> dict[str, Any]:
        """
        Gets the state and settings of the telnet M2M protocol currently set on the device.

        Returns
        -------
            JSON object containing the current state of the telnet M2M protocol.
        """
        pass

    @abstractmethod
    def set_telnet_api_state(
        self,
        protocol_enabled: bool | None = None,
        port: int | None = None,
        read_enabled: bool | None = None,
        read_auth: tuple[str, str] | None = None,
        write_enabled: bool | None = None,
        write_auth: tuple[str, str] | None = None,
    ) -> None:
        """
        Sets the state and settings of the telnet M2M protocol currently set on the device.

        Parameters
        ----------
        protocol_enabled : bool
            Whether the protocol should be enabled or disabled. If None, keeps the settings already on device.
        port: int
            The port on which the protocol will communicate. If None, keeps the settins already on device.
        read_enabled : bool
            Whether the read only portion of the protocol should be enabled or disabled. If None, keeps the settins
            already on device.
        read_auth : Tuple[str, str]
            Authentication pair tuple for read only in the format ("username", "password") If None, keeps the settins
            already on device.
        write_enabled: bool
            Whether the write only portion of the protocol should be enabled or disabled. If None, keeps the settins
            already on device.
        write_auth : Tuple[str, str]
            Authentication pair tuple for write only in the format ("username", "password") If None,
            keeps the settins already on device.

        Returns
        -------

        """
        pass

    # region XML
    @abstractmethod
    def get_xml_api_state(self) -> dict[str, Any]:
        """
        Get the XML M2M API state of the device.

        Returns
        -------
            JSON object containing the XML API information.
        """
        pass

    @abstractmethod
    def set_xml_api_state(
        self,
        protocol_enabled: bool | None = None,
        read_enable: bool | None = None,
        write_enable: bool | None = None,
        read_auth: tuple[str, str] | None = None,
        write_auth: tuple[str, str] | None = None,
    ) -> None:
        """
        Function for configuring the XML M2M on the device. Any argument left as None keeps the value currently
        configured on the device.

        Parameters
        ----------
        protocol_enabled: bool
            Toggle of the enabled protocol. Not that if any other protocols are enabled, this one is to take precedence.
        read_enable: bool
            Enable Read-Only portion of the API. This uses a different authentication from the Read-Write permissions.
        write_enable: bool
            Enable Read-Write portion of the API. Can be enabled regardless of Read-Only.
        read_auth: tuple[str, str]
            A tuple of the authentication pair for the Read-Only portion of the API. This does not have to be same as
            the write_auth.
        write_auth: tuple[str, str]
            A tuple of the authentication pair for the Read-Write portion of the API. This does not have to be same as
            the read_auth.

        Returns
        -------
            Bool representing the success of the operation.
        """
        pass

    @abstractmethod
    def get_xml(self, xml_auth: tuple[str, str]) -> Element:
        """
        Gets the XML information from the device. This contains full information about the device.

        Parameters
        ----------
        xml_auth: tuple
            Authentication pair tuple

        Returns
        -------
            XML as ElementTree containing the device information and related values.
        """
        pass

    # endregion

    # endregion

    @abstractmethod
    def get_rules(self) -> list[dict[str, Any]]:
        """
        Gets the list of all rules on the device and their configuration.

        Returns
        -------
            A list of all rules, enabled or disabled on the device in JSON format.
        """
        pass

    @abstractmethod
    def get_enabled_rules(self) -> list[dict[str, Any]]:
        """
        Gets the list of all enabled rules on the device and their configuration.

        Returns
        -------
            A list of all enabled rules on the device in JSON formate.
        """
        pass

    @abstractmethod
    def get_disabled_rules(self) -> list[dict[str, Any]]:
        """
        Gets the list of all disabled rules on the device and their configuration.

        Returns
        -------
            A list of all disabled rules on the device in JSON format.
        """
        pass

    @abstractmethod
    def get_rule_by_name(self, rule_name: str) -> dict[str, Any]:
        """
        Gets a rule based on its name.

        Parameters
        ----------
        rule_name : str
            The name of the rule to fetch.

        Returns
        -------
            The rule's "name", "enabled" and "config", the config parsed into a dict.
        """
        pass

    @abstractmethod
    def create_rule(self, enable: bool, name: str, config: dict[str, Any]) -> None:
        """
        Creates a rule on the device. Raises ElementAlreadyExists if a rule of the given name is already present.

        Parameters
        ----------
        enable : bool
            Whether the rule is enabled once it's created.
        name : str
            Name of the rule to create, 1 to 15 characters without "/".
        config : dict[str, Any]
            The rule's configuration with its "conditions", "filters" and "actions", in the format of the "config" that
            get_rule_by_name() returns. "conditions" and "actions" are required, and the config takes at most 1024
            bytes as JSON.

        Raises
        ------
        ElementAlreadyExists
            A rule of that name exists.
        InvalidParameterValueError
            enable isn't a bool, the name or the config is outside the limits above.
        CommunicationError
            The device doesn't give the new rule within 5 s. The method returns once it does,
            at least 1 s after the device's answer.
        """
        pass

    @abstractmethod
    def set_rule(self, name: str, enabled: bool | None = None, config: dict[str, Any] | None = None) -> None:
        """
        Changes an existing rule: enables or disables it, or replaces its configuration. None keeps the value the
        device has. A rule can't be renamed.

        Parameters
        ----------
        name : str
            The name of the rule.
        enabled : bool, optional
            Whether the rule is enabled.
        config : dict[str, Any], optional
            The rule's configuration, as for create_rule().

        Raises
        ------
        ElementNotFound
            There is no rule of that name.
        InvalidParameterValueError
            enabled isn't a bool, or config is outside the limits of create_rule().
        """
        pass

    @abstractmethod
    def delete_rule_by_name(self, name: str) -> None:
        """
        Deletes a rule from the device given its name. Raises ElementNotFound if the rule isn't found.

        Parameters
        ----------
        name : str
            The name of the rule to delete.

        Returns
        -------

        """
        pass

    @abstractmethod
    def get_watchdogs(self) -> list[dict[str, Any]]:
        """
        Gets the list of all watchdogs, enabled or disabled on the device.

        Returns
        -------
            List of all watchdogs, enabled or disabled on the device in JSON format.
        """
        pass

    @abstractmethod
    def get_enabled_watchdogs(self) -> list[dict[str, Any]]:
        """
        Gets all enabled watchdogs  on the device.

        Returns
        -------
            List of all enabled watchdogs on the device in JSON format.
        """
        pass

    @abstractmethod
    def get_disabled_watchdogs(self) -> list[dict[str, Any]]:
        """
        Gets all disabled watchdogs on the device.

        Returns
        -------
            List of all disabled watchdogs on the device in JSON format.
        """
        pass

    @abstractmethod
    def get_watchdog_by_name(self, watchdog_name: str) -> dict[str, Any]:
        """
        Gets a watchdog based on its name.

        Parameters
        ----------
        watchdog_name : str
            The name of the watchdog to fetch.

        Returns
        -------
            The watchdog's "name", "enabled" and "config", the config parsed into a dict.
        """
        pass

    @abstractmethod
    def get_schedules(self) -> list[dict[str, Any]]:
        """
        Gets the list of all the schedules available on the device.

        Returns
        -------
            Returns a list of all schedules on the device in JSON format.
        """
        pass

    @abstractmethod
    def create_watchdog(self, enable: bool, name: str, config: dict[str, Any]) -> None:
        """
        Creates a watchdog on the device. Raises ElementAlreadyExists if a watchdog of the given name is already
        present.

        Parameters
        ----------
        enable : bool
            Whether the watchdog is enabled once it's created.
        name : str
            Name of the watchdog to create, 1 to 15 characters without "/".
        config : dict[str, Any]
            The watchdog's configuration, such as "target", "pingInterval", "timeout" and "maxRestarts", in the format
            of the "config" that get_watchdog_by_name() returns. "target", "pingInterval", "maxTimeouts",
            "timeToReboot" and "maxRestarts" are required, and the config takes at most 1024 bytes as JSON.

        Raises
        ------
        ElementAlreadyExists
            A watchdog of that name exists.
        InvalidParameterValueError
            enable isn't a bool, the name or the config is outside the limits above.
        CommunicationError
            The device doesn't give the new watchdog within 5 s. The method returns once it does,
            at least 1 s after the device's answer.
        """
        pass

    @abstractmethod
    def set_watchdog(self, name: str, enabled: bool | None = None, config: dict[str, Any] | None = None) -> None:
        """
        Changes an existing watchdog: enables or disables it, or replaces its configuration. None keeps the value the
        device has. A watchdog can't be renamed.

        Parameters
        ----------
        name : str
            The name of the watchdog.
        enabled : bool, optional
            Whether the watchdog is enabled.
        config : dict[str, Any], optional
            The watchdog's configuration, as for create_watchdog().

        Raises
        ------
        ElementNotFound
            There is no watchdog of that name.
        InvalidParameterValueError
            enabled isn't a bool, or config is outside the limits of create_watchdog().
        """
        pass

    @abstractmethod
    def delete_watchdog_by_name(self, name: str) -> None:
        """
        Deletes a watchdog from the device given its name. Raises ElementNotFound if the watchdog isn't found.

        Parameters
        ----------
        name : str
            The name of the watchdog to delete.
        """
        pass

    @abstractmethod
    def create_schedule(self, name: str, intervals: list[dict[str, Any]]) -> None:
        """
        Creates a scedulule on the device given its configuration JSON.

        Parameters
        ----------
        name : str
            Name of the schedule to create, 1 to 15 characters without "/".
        intervals : list[dict]
            A list of intervals where the schedule will be active, each with "from" (0 to 86399) and "to" (0 to 86400)
            in seconds since midnight and the days "mon" to "sun" as booleans. At least one: the firmware up to 5.4.0
            doesn't handle a schedule without intervals.

        Raises
        ------
        ElementAlreadyExists
            A schedule of that name exists.
        InvalidParameterValueError
            The name or an interval is outside the limits above.
        CommunicationError
            The device doesn't give the new schedule within 5 s. The method returns once it does,
            at least 1 s after the device's answer.
        """

    @abstractmethod
    def set_schedule(self, name: str, intervals: list[dict[str, Any]]) -> None:
        """
        Replaces the intervals of an existing schedule. A schedule can't be renamed. The device stores one interval per
        day, so an interval for several days reads back as one per day.

        Parameters
        ----------
        name : str
            The name of the schedule.
        intervals : list[dict]
            The intervals, as for create_schedule(): "from" and "to" in seconds since midnight and the days "mon" to
            "sun" as booleans, at least one.

        Raises
        ------
        ElementNotFound
            There is no schedule of that name.
        InvalidParameterValueError
            An interval is outside the limits of create_schedule().
        """
        pass

    @abstractmethod
    def get_schedule_by_name(self, schedule_name: str) -> dict[str, Any]:
        """
        Gets a schedule based on its name. Raises ElementNotFound if the schedule isn't found.

        Parameters
        ----------
        schedule_name : str
            The name of the schedule to fetch.

        Returns
        -------
            A JSON object containing the schedule information.
        """
        pass

    @abstractmethod
    def get_schedule_id(self, schedule_name: str) -> int:
        """
        Gets the schedule ID for a schedule based on its name. Raises ElementNotFound if schedule isn't found.

        Parameters
        ----------
        schedule_name : str
            The name of the schedule to fetch.

        Returns
        -------
            An integer representing the schedule ID.
        """
        pass

    @abstractmethod
    def get_schedule_names(self) -> list[str]:
        """
        Gets all the schedules available on the device.

        Returns
        -------
            A list containing only the names of the available schedules.
        """
        pass

    @abstractmethod
    def get_active_schedules(self) -> list[dict[str, Any]]:
        """
        Gets the schedules that are active now: those with an interval that covers the device's local time, whether or
        not an output uses them.

        Returns
        -------
            A list of all active schedules on the device in JSON format, as get_schedules() gives them.
        """
        pass

    @abstractmethod
    def delete_schedule(self, schedule_id: int) -> None:
        """
        Deletes a schedule from the device.

        Parameters
        ----------
        schedule_id : int
            The schedule ID to delete.

        Returns
        -------
        """
        pass

    @abstractmethod
    def delete_schedule_by_name(self, schedule_name: str) -> None:
        """
        Deletes a schedule from the device given its name.

        Parameters
        ----------
        schedule_name : str
            The name of the schedule to delete. Raises ElementNotFound if schedule isn't found.

        Returns
        -------
        """

    @abstractmethod
    def get_system_log(self) -> list[dict[str, Any]]:
        """
        Gets the system log of the device.

        Returns
        -------
        list[dict[str, Any]]
            A list of JSON objects, where each dictionary contains details of a single system log entry. In the
            format of {"timestamp": "x", "type": "y", "message": "z"}
        """
        pass

    @abstractmethod
    def clear_system_log(self) -> None:
        """
        Clears the system log of the device.
        Returns
        -------
        """
        pass

    @abstractmethod
    def get_pabs(self) -> list[dict[str, Any]]:
        """
        Gets the list of PABs, enabled or disabled on the device.
        Returns
        -------
            A list of JSON objects, where each dictionary contains details of a single PAB entry from the device.
        """
        pass

    @abstractmethod
    def get_pab_by_name(self, pab_name: str) -> dict[str, Any]:
        """
        Gets a PAB and its configuration based on its name. Raises ElementNotFound if the PAB isn't found.

        Parameters
        ----------
        pab_name : str
            The name of the PAB to fetch.

        Returns
        -------
            A JSON object containing the PAB information.
        """
        pass

    @abstractmethod
    def get_enabled_pabs(self) -> list[dict[str, Any]]:
        """
        Gets the list of enabled PABs on the device.

        Returns
        -------
            A list of JSON objects, where each dictionary contains details of a single enabled PAB entry from the
            device.
        """
        pass

    @abstractmethod
    def get_disabled_pabs(self) -> list[dict[str, Any]]:
        """
        Gets the list of disabled PABs on the device.

        Returns
        -------
            A list of JSON objects, where each dictionary contains details of a single disabled PAB entry from the
            device.
        """
        pass

    @abstractmethod
    def create_pab(self, enable: bool, name: str, config: dict[str, Any]) -> None:
        """
        Creates a PAB on the device. Raises ElementAlreadyExists if a PAB of the given name is already present.

        Parameters
        ----------
        enable : bool
            Whether the PAB is enabled once it's created.
        name : str
            Name of the PAB to create, 1 to 15 characters without "/".
        config : dict[str, Any]
            The PAB's configuration, such as "type", "source", "lowerBound" and "upperBound", in the format of the
            "config" that get_pab_by_name() returns. "type" is "RANGE", "ZONES" or "DAYLIGHT"; RANGE needs "source",
            "lowerBound", "upperBound" and "timeHysteresis", ZONES "source", "thresholds" and "timeHysteresis". The
            config takes at most 1024 bytes as JSON.

        Raises
        ------
        ElementAlreadyExists
            A PAB of that name exists.
        InvalidParameterValueError
            enable isn't a bool, the name or the config is outside the limits above.
        CommunicationError
            The device doesn't give the new PAB within 5 s. The method returns once it does,
            at least 1 s after the device's answer.
        """
        pass

    @abstractmethod
    def set_pab(self, name: str, enabled: bool | None = None, config: dict[str, Any] | None = None) -> None:
        """
        Changes an existing PAB: enables or disables it, or replaces its configuration. None keeps the value the
        device has. A PAB can't be renamed.

        Parameters
        ----------
        name : str
            The name of the PAB.
        enabled : bool, optional
            Whether the PAB is enabled.
        config : dict[str, Any], optional
            The PAB's configuration, as for create_pab().

        Raises
        ------
        ElementNotFound
            There is no PAB of that name.
        InvalidParameterValueError
            enabled isn't a bool, or config is outside the limits of create_pab().
        """
        pass

    @abstractmethod
    def delete_pab_by_name(self, pab_name: str) -> None:
        """
        Deletes a PAB from the device given its name. Raises ElementNotFound if the PAB isn't found.

        Parameters
        ----------
        pab_name : str
            The name of the PAB to delete.

        Returns
        -------

        """
        pass

    @abstractmethod
    def upload_https_private_key(self, keyfile: str) -> None:
        """
        Uploads the private key of the device's HTTPS server, a PEM file. Upload the matching certificate with
        upload_https_certificate as well.

        The device reads its HTTPS key and certificate only when the HTTPS server starts, at boot. Restart the device
        after uploading both, for example with system_reset(). Until then an HTTPS server that is already running keeps
        the old key and certificate.

        Parameters
        ----------
        keyfile : str
            Path of the PEM file with the private key.

        Raises
        ------
        FeatureNotSupported
            The device runs firmware older than 5.0.0.
        InvalidParameterValueError
            The file is empty, larger than 8192 bytes, or doesn't hold one unencrypted private key as PEM. Nothing is sent.
        """
        pass

    @abstractmethod
    def upload_https_certificate(self, certfile: str) -> None:
        """
        Uploads the certificate of the device's HTTPS server, a PEM file. It has to match the private key uploaded with
        upload_https_private_key.

        The device reads its HTTPS key and certificate only when the HTTPS server starts, at boot. Restart the device
        after uploading both, for example with system_reset(). Until then an HTTPS server that is already running keeps
        the old key and certificate.

        Parameters
        ----------
        certfile : str
            Path of the PEM file with the certificate.

        Raises
        ------
        FeatureNotSupported
            The device runs firmware older than 5.0.0.
        InvalidParameterValueError
            The file is empty, larger than 8192 bytes, or doesn't hold certificates as PEM. Nothing is sent.
        """
        pass

    @abstractmethod
    def get_version_revision(self) -> str:
        """
        Fetches the revision of the current firmware version.

        Returns
        -------
        str
            8-digit hash of the version revision
        """
        pass

    @abstractmethod
    def get_input_list(self) -> dict[str, Any]:
        """
        Returns the device's inputs as the device sends them: {"items": [...]}, each with id, name, state, s0Counter,
        temperature, temperatureUnit and, from firmware 5.2.0 on, humidity. Without a sensor the temperature is 999.0
        and the humidity 999.
        """
        pass

    @abstractmethod
    def get_input_data(self, input_id: int) -> dict[str, Any]:
        """
        Returns one input's item of get_input_list().

        Raises
        ------
        InvalidSocketIndex
            The device has no input with this number.
        """
        pass

    @abstractmethod
    def rename_input(self, input_id: int, name: str) -> None:
        """
        Renames the input (name in get_input_data()).

        Raises
        ------
        InvalidParameterValueError
            The name isn't a string.
        InvalidSocketIndex
            The device has no input with this number.
        """
        pass

    @abstractmethod
    def set_input_temperature_unit(self, input_id: int, unit: TemperatureUnit) -> None:
        """
        Sets the unit the input's temperature is reported in (temperatureUnit in get_input_data()).

        Parameters
        ----------
        input_id: int
            The number of the input.
        unit: TemperatureUnit
            TemperatureUnit.CELSIUS or FAHRENHEIT.

        Raises
        ------
        InvalidParameterValueError
            The unit isn't a TemperatureUnit.
        InvalidSocketIndex
            The device has no input with this number.
        """
        pass

    # TODO: Review method
    @abstractmethod
    def get_system_datetime(self) -> dict[str, Any]:
        """
        Gets current system date, time, timezone, and NTP configuration.
        """
        pass

    # TODO: Review method
    @abstractmethod
    def set_system_datetime(
        self,
        ntp_enabled: bool | None = None,
        ntp_server: str | None = None,
        timezone: str | None = None,
        time: int | None = None,
    ) -> None:
        """
        Sets system date, time, timezone, and NTP configuration. Any argument left as None keeps the value
        currently configured on the device.

        Parameters
        ----------
        ntp_enabled: bool | None
            Whether the device synchronises its clock with an NTP server.
        ntp_server: str | None
            The NTP server to synchronise with, e.g. "pool.ntp.org", at most 128 characters on 5.x firmware.
        timezone: str | None
            The timezone name, e.g. "Europe/Prague". On 5.x firmware one of constants.TIMEZONES, from 5.3.0 also of
            constants.TIMEZONES_SINCE_5_3: the firmware keeps another name and doesn't apply it.
        time: int | None
            The device time as a Unix timestamp in seconds, 0 to 4294967295 on 5.x firmware.

        Raises
        ------
        InvalidParameterValueError
            A value is of the wrong type or outside these limits (5.x firmware). Nothing is read or sent.
        """
        pass

    # TODO: Review method
    @abstractmethod
    def system_reset(self) -> None:
        """
        Restarts the device and returns once it is reachable again, about 10 s later. A reset sent on a connection the
        device had already dropped is sent again, and the restart is checked through the uptime.

        Raises
        ------
        CommunicationError
            The device didn't restart, or didn't come back.
        FeatureNotSupported
            On firmware 5.1.x, which can't be restarted over the WebSocket API. That came with 5.2.0.
        """
        pass

    @abstractmethod
    def load_defaults(self) -> None:
        """
        Resets the device to its factory default configuration, which restarts it. Afterwards the device has only the
        user admin, with the password admin. Waits until the device is back and logs in as admin with that password;
        the device object uses these credentials from then on. The device restarts twice: once to load the defaults,
        and once more when it marks itself installed after getting a network address. This method returns after both.

        The network settings are reset too. A device that had a static IP address can come back at another address,
        and logging back in then fails. The device comes back with its HTTP server on port 80 and HTTPS switched off,
        so a device object connected over HTTPS or on another port switches to HTTP on port 80.

        Raises
        ------
        UnauthorizedError
            The device refused the request for the logged-in user.
        DeviceError
            The device refused the request for another reason.
        CommunicationError
            The device didn't come back within LOAD_DEFAULTS_TIMEOUT seconds, or came back with its old users, so the
            defaults weren't loaded.
        AuthError
            The device came back but refused admin with the default password.
        """
        pass

    # TODO: Review method
    @abstractmethod
    def get_ethernet_settings(self) -> dict[str, Any]:
        """
        Gets Ethernet network interface configuration (MAC, networkMode, IP, netmask, gateway, DNS).
        """
        pass

    # TODO: Review method
    @abstractmethod
    def set_ethernet_settings(
        self,
        network_mode: NetworkMode | str | None = None,
        ip: str | None = None,
        netmask: str | None = None,
        gateway: str | None = None,
        dns: str | None = None,
    ) -> None:
        """
        Sets Ethernet network interface configuration (DHCP or static IP parameters).
        Any argument left as None keeps the value currently configured on the device. When switching from DHCP to
        "static", ip, netmask and gateway are required.

        Parameters
        ----------
        network_mode: NetworkMode | str | None
            NetworkMode.DHCP or STATIC, or "dhcp" or "static".
        ip: str | None
            The IPv4 address the device should use.
        netmask: str | None
            The network mask for the subnet.
        gateway: str | None
            Gateway IPv4 for the device.
        dns: str | None
            The DNS server the device will use for domain resolution.
        """
        pass

    # TODO: Review method
    @abstractmethod
    def get_ethernet_status(self) -> dict[str, Any]:
        """
        Gets Ethernet interface connection status.
        """
        pass

    # TODO: Review method
    @abstractmethod
    def get_wifi_status(self) -> dict[str, Any]:
        """
        Gets Wi-Fi interface link and connection status.
        """
        pass

    # TODO: Review method
    @abstractmethod
    def get_server_settings(self) -> dict[str, Any]:
        """
        Gets web server HTTP / HTTPS ports and enablement configuration.
        """
        pass

    # TODO: Review method
    @abstractmethod
    def set_server_settings(
        self,
        http_enable: bool | None = None,
        http_port: int | None = None,
        https_enable: bool | None = None,
        https_port: int | None = None,
    ) -> None:
        """
        Sets which web server the device runs, HTTP or HTTPS, and their ports. The device runs one of them, not both:
        enabling one disables the other. Arguments left at None keep the device's current values.

        Any change restarts the device. This method waits until the device is back and logs in again, over HTTPS after
        a switch to HTTPS and over HTTP after a switch back, and on the new port after a change of the port of the
        server in use, which takes 15 to 25 seconds. The device object keeps that scheme and port (use_https, port).
        Settings the device already has aren't sent, so they don't restart it.

        Parameters
        ----------
        http_enable : bool | None
            Run the HTTP server. False runs the HTTPS server instead.
        http_port : int | None
            Port of the HTTP server.
        https_enable : bool | None
            Run the HTTPS server. False runs the HTTP server instead.
        https_port : int | None
            Port of the HTTPS server.

        Raises
        ------
        InvalidParameterValueError
            http_enable and https_enable are both True or both False, either isn't a bool, or a port isn't a whole
            number from 1 to 65535. Nothing is read or sent.
        UnauthorizedError
            The device refused the change for the logged-in user.
        DeviceError
            The device refused the change for another reason.
        CommunicationError
            The device wasn't back within WEB_SERVER_RESTART_TIMEOUT seconds.
        """
        pass

    # TODO: Review method
    @abstractmethod
    def get_global_measurement(self) -> dict[str, Any]:
        """
        Gets device-wide global power measurements (voltage, frequency, total energy, power factor, etc.).
        """
        pass

    # TODO: Review method
    @abstractmethod
    def get_outputs_list(self) -> list[dict[str, Any]]:
        """
        Gets summary list of outputs with socket types, schedule associations, and status.
        """
        pass

    @abstractmethod
    def get_firmware_updates_list(self) -> list[dict[str, Any]]:
        """
        Has the device check the NETIO update server for newer firmware, like "Check for update" in the web interface,
        and waits for the answer, which takes a few seconds. NETIO Cloud doesn't have to be enabled for it.

        An answer younger than FIRMWARE_LIST_CACHE_TIME seconds (2 minutes) is reused instead of checking again, also
        by is_update_available() and update_firmware_online(). When a check fails after an earlier one succeeded, the
        device keeps the earlier answer, and this returns it.

        Returns
        -------
            The newer firmware the server offers, each a dict with name, version, downloadUrl (including the low-level
            system), downloadUrlNoMcu (the device firmware only) and releaseNoteEn. An empty list when there is no
            newer firmware.

        Raises
        ------
        CommunicationError
            The device got no answer from the update server, none within FIRMWARE_LIST_TIMEOUT seconds, or lists an
            offer without its version or links, which the message names (5.x firmware).
        FeatureNotSupported
            The firmware is older than 5.1.0. There the NETIO Cloud starts online updates, and the device can't check
            for them itself.
        """
        pass

    @abstractmethod
    def is_update_available(self) -> bool:
        """
        Has the device check the NETIO update server for newer firmware through get_firmware_updates_list(), which takes
        a few seconds. The answer is reused for FIRMWARE_LIST_CACHE_TIME seconds, so update_firmware_online() right
        after this doesn't check again.

        Returns
        -------
            True when the server offers newer firmware, which update_firmware_online() installs.

        Raises
        ------
        CommunicationError
            The device got no answer from the update server, or none within FIRMWARE_LIST_TIMEOUT seconds.
        FeatureNotSupported
            The firmware is older than 5.1.0.
        """
        pass

    @abstractmethod
    def update_firmware_online(
        self, include_low_level_system: bool = False, version: str | None = None
    ) -> "NETIODevice":
        """
        Updates the device to firmware the NETIO update server offers, like "Update device firmware" in the web
        interface, and waits until the device runs it. The device downloads the firmware itself and restarts. This
        takes a few minutes, and the device can't be reached in between. A failed download restarts the device as well.
        The device may try again after that restart, ONLINE_UPDATE_ATTEMPTS attempts in all; when it doesn't start
        another attempt within ONLINE_UPDATE_RETRY_WAIT seconds, the update counts as failed.

        Parameters
        ----------
        include_low_level_system : bool
            Also update the low-level system (the MCU firmware), like "Update incl. low-level system" in the web
            interface.
        version : str | None
            The version to install, such as "5.3.2", one of the versions get_firmware_updates_list() returns. Only
            firmware the server offers is installed. None installs the newest one on offer.

        Returns
        -------
            The device object for the updated firmware. NetioManager creates it anew, and it can be of another class
            than this one, so use it in place of this object. When no version is requested and the server offers no
            newer firmware, nothing is updated and this object is returned.

        Raises
        ------
        ElementNotFound
            The server doesn't offer the requested version. Nothing is sent to start an update.
        CommunicationError
            The device didn't start the update, came back from a failed attempt and didn't start another, didn't run
            the new firmware after its last attempt, or not within ONLINE_UPDATE_TIMEOUT seconds.
        FeatureNotSupported
            The firmware is older than 5.1.0. There the NETIO Cloud starts online updates, not the device.
        """
        pass

    @abstractmethod
    def update_firmware_incl_low_level_online(self, version: str | None = None) -> "NETIODevice":
        """
        Updates the device and its low-level system (the MCU firmware) to firmware the NETIO update server offers, like
        "Update incl. low-level system" in the web interface. A shortcut for
        update_firmware_online(include_low_level_system=True), see there.

        Parameters
        ----------
        version : str | None
            The version to install, such as "5.3.2", which the server has to offer. None installs the newest one on
            offer.

        Returns
        -------
            The device object for the updated firmware, or this object when no version is requested and the server
            offers no newer firmware.

        Raises
        ------
        ElementNotFound
            The server doesn't offer the requested version. Nothing is sent to start an update.
        """
        pass

    # TODO: Review method
    @abstractmethod
    def get_system_lock(self) -> dict[str, Any]:
        """
        Gets current system lock status (e.g. while performing cloud synchronization).
        """
        pass

    # TODO: Review method
    @abstractmethod
    def get_system_notifications(self) -> list[dict[str, Any]]:
        """
        Gets active system notification/error messages.
        """
        pass
