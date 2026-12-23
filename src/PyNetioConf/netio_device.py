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
    A NETIO device: NetioManager.init_device() returns an object of the class for the device's firmware, and this
    class documents every method.

    The methods are also in groups: device.outputs.set(1, True) calls set_output(1, True). The library is made for the
    WebSocket API of firmware 5.1.x and newer. On firmware 2.x to 4.x, methods the library doesn't implement raise
    NotImplementedError and those the firmware lacks FeatureNotSupported, and a setter may need arguments that 5.x
    keeps as the device has them when they are None.

    On 5.x a request the device answers with an error raises DeviceError, and one the logged-in user lacks the
    privilege for raises UnauthorizedError, a PermissionError. On firmware 2.x to 4.x an error reply raises
    CommunicationError, and a missing privilege PermissionError.

    ESP500Device, ESP520Device and ESP540Device set up their attributes in their own __init__ without calling this
    one: an attribute added here goes into theirs as well.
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
        *,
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

        # Creates the device object of the new firmware's class after a firmware update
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
        """Ethernet, Wi-Fi, the web server and its HTTPS key and certificate."""
        return Network(self)

    @cached_property
    def system(self) -> System:
        """
        The device itself: versions and information, settings, clock, uptime, locating, restart and defaults,
        configuration files, system lock, notifications and log.
        """
        return System(self)

    @cached_property
    def firmware(self) -> Firmware:
        """Firmware updates."""
        return Firmware(self)

    @cached_property
    def protocols(self) -> Protocols:
        """The M2M protocols and NETIO Cloud, each under its own name."""
        return Protocols(self)

    # endregion

    # region Session
    @abstractmethod
    def login(self, username: str, password: str, *, logout: bool = False) -> str:
        """
        Logs in to the device.

        After a successful login the device object keeps username and password, which users.change_own_password()
        and the logins after a dropped connection use. When the user is a different one than before, user_permissions
        is read again for the new user.

        Parameters
        ----------
        username : str
            The user to log in as.
        password : str
            The user's password.
        logout : bool
            Whether to log out of the current session first.

        Returns
        -------
        str
            The session ID on firmware 2.x to 4.x. Firmware 5.x has no session ID, the WebSocket connection is the
            session, and the string returned there carries no meaning.

        Raises
        ------
        AuthError
            The device refused the username or password (5.x). The login isn't tried again: repeated failures make
            the device refuse every login for a while.
        CommunicationError
            No login succeeded, on 5.x after 3 attempts. On firmware 2.x to 4.x also a refused login.
        """
        pass

    @abstractmethod
    def logout(self) -> None:
        """
        Logs out of the device, ending the session. On 5.x firmware this closes the WebSocket connection, so the
        device frees the session at once, and stops the keep-alive. A request sent after logging out logs in again.
        """
        pass

    @abstractmethod
    def ping(self) -> bool:
        """
        Checks that the device answers. On firmware 5.1.x it returns True without asking the device.

        Returns
        -------
        bool
            True when the device answers. On firmware 2.x to 4.x, False for a reply other than 200 without an error
            in it.

        Raises
        ------
        CommunicationError
            The device doesn't answer, or on firmware 2.x to 4.x answers with an error.
        """
        pass

    # endregion

    # region Device Information
    @abstractmethod
    def get_version(self) -> str:
        """
        Gets the firmware version, such as "5.3.3".

        Returns
        -------
        str
            The version number without the build details of system.get_version_detailed().
        """
        pass

    @abstractmethod
    def get_version_detailed(self) -> str:
        """
        Gets the firmware version with its build details.

        Returns
        -------
        str
            On 5.x the device's fwVersion, such as "5.3.3 - 1.55(1.55) - 0  4k". On firmware 2.x to 4.x the
            version data as a dict.
        """
        pass

    @abstractmethod
    def get_features(self) -> dict[str, Any]:
        """
        Gets the device's features. On 5.x it is the same as system.get_info().

        Returns
        -------
        dict[str, Any]
            On 5.x the device's information, such as outputCount, inputCount, wifiSupport and ethSupport.
        """
        pass

    # endregion

    # region Outputs
    # region Output Control
    @abstractmethod
    def get_output_state(self, output_id: int) -> bool:
        """
        Gets whether an output is on.

        Parameters
        ----------
        output_id : int
            The number of the output.

        Returns
        -------
        bool
            True when the output is on.

        Raises
        ------
        InvalidSocketIndex
            The device has no output with this number.
        """
        pass

    @abstractmethod
    def set_output(self, output_id: int, state: bool) -> None:
        """
        Switches an output on or off.

        Parameters
        ----------
        output_id : int
            The number of the output.
        state : bool
            True switches the output on, False off.

        Raises
        ------
        InvalidParameterValueError
            The state isn't a bool.
        InvalidSocketIndex
            The device has no output with this number.
        """
        pass

    @abstractmethod
    def set_outputs_unified(self, state: bool) -> None:
        """
        Switches all outputs on or off, on an NBUS master its clients' outputs too.

        Parameters
        ----------
        state : bool
            True switches the outputs on, False off.

        Raises
        ------
        InvalidParameterValueError
            The state isn't a bool.
        """
        pass

    @abstractmethod
    def set_output_action(self, output_id: int, action: OutputAction) -> None:
        """
        Controls an output: switches it on or off, toggles it, or switches it for its reset delay (short on, short off).
        outputs.set(), outputs.reset(), outputs.short_on() and outputs.toggle() do the same for one action each.

        Parameters
        ----------
        output_id : int
            The number of the output.
        action : OutputAction
            What to do, OutputAction.ON, OFF, SHORT_ON, SHORT_OFF or TOGGLE; the value as a string, such as "son",
            works as well. The short actions last the output's reset delay (resetDelay in outputs.get_data(), set with
            outputs.set_reset_delay()).

        Raises
        ------
        InvalidParameterValueError
            The action isn't one of OutputAction.
        InvalidSocketIndex
            The device has no output with this number.
        """
        pass

    @abstractmethod
    def reset_output(self, output_id: int) -> None:
        """
        Resets the output: switches it off for its reset delay, then on again (short off).

        Parameters
        ----------
        output_id : int
            The number of the output.

        Raises
        ------
        InvalidSocketIndex
            The device has no output with this number.
        """
        pass

    @abstractmethod
    def short_on_output(self, output_id: int) -> None:
        """
        Switches the output on for its reset delay, then off again (short on).

        Parameters
        ----------
        output_id : int
            The number of the output.

        Raises
        ------
        InvalidSocketIndex
            The device has no output with this number.
        """
        pass

    @abstractmethod
    def toggle_output(self, output_id: int) -> None:
        """
        Switches the output to the opposite state.

        Parameters
        ----------
        output_id : int
            The number of the output.

        Raises
        ------
        InvalidSocketIndex
            The device has no output with this number.
        """
        pass

    @abstractmethod
    def set_output_reset_delay(self, output_id: int, reset_delay: int) -> None:
        """
        Sets how long outputs.reset() and outputs.short_on() keep the output switched (resetDelay in
        outputs.get_data()).

        Parameters
        ----------
        output_id : int
            The number of the output.
        reset_delay : int
            The delay in milliseconds, 100 to 4294967295. Firmware 5.x stores a delay above 2147483647 as 2147483647.

        Raises
        ------
        InvalidParameterValueError
            The delay isn't a whole number in that range.
        InvalidSocketIndex
            The device has no output with this number.
        """
        pass

    @abstractmethod
    def set_output_power_up_state(self, output_id: int, state: OutputPowerUpState) -> None:
        """
        Sets the state the output takes when the device powers up after a power loss (default in outputs.get_data()).
        A restart of the device keeps the outputs as they are.

        Parameters
        ----------
        output_id : int
            The number of the output.
        state : OutputPowerUpState
            OutputPowerUpState.ON, OFF or LAST, the state before the power loss; the value as a string, such as
            "last", works as well.

        Raises
        ------
        InvalidParameterValueError
            The state isn't one of OutputPowerUpState.
        InvalidSocketIndex
            The device has no output with this number.
        """
        pass

    @abstractmethod
    def set_output_power_up_interval(self, output_id: int, power_up_interval: int) -> None:
        """
        Sets the output's power-up interval (powerUpInterval in outputs.get_data(), "Output PowerUp interval" on the
        web interface).

        Parameters
        ----------
        output_id : int
            The number of the output.
        power_up_interval : int
            The interval in milliseconds, 0 to 4294967295. Firmware 5.x stores an interval above 2147483647 as
            2147483647.

        Raises
        ------
        InvalidParameterValueError
            The interval isn't a whole number in that range.
        InvalidSocketIndex
            The device has no output with this number.
        """
        pass

    @abstractmethod
    def rename_output(self, output_id: int, output_name: str) -> None:
        """
        Renames an output.

        Parameters
        ----------
        output_id : int
            The number of the output.
        output_name : str
            The output's new name.

        Raises
        ------
        InvalidParameterValueError
            The name isn't a string (5.x).
        CommunicationError
            The device returned no configuration for the output, as for an output it doesn't have (5.x). Firmware 2.x
            to 4.x raise InvalidSocketIndex for that.
        """
        pass

    @abstractmethod
    def set_output_schedule(self, output_id: int, schedule_id: int, *, enabled: bool | None = None) -> None:
        """
        Sets the schedule an output follows, by the schedule's id, and whether it follows it.

        Parameters
        ----------
        output_id : int
            The number of the output.
        schedule_id : int
            The id of the schedule, 0 for none.
        enabled : bool | None
            Whether the output follows the schedule. None keeps the state the device has.

        Raises
        ------
        CommunicationError
            The device returned no configuration for the output, as for an output it doesn't have (5.x). Firmware 2.x
            to 4.x raise InvalidSocketIndex for that.
        """
        pass

    @abstractmethod
    def get_output_schedule(self, output_id: int) -> dict[str, Any]:
        """
        Gets the schedule an output follows and whether it follows it.

        Parameters
        ----------
        output_id : int
            The number of the output.

        Returns
        -------
        dict[str, Any]
            {"id": <schedule id, 0 for none>, "on": <bool>}.
        """
        pass

    @abstractmethod
    def get_output_schedule_id(self, output_id: int) -> int:
        """
        Gets the id of the schedule an output follows.

        Parameters
        ----------
        output_id : int
            The number of the output.

        Returns
        -------
        int
            The schedule's id, 0 for none.
        """
        pass

    @abstractmethod
    def set_output_schedule_state(self, output_id: int, schedule_enabled: bool) -> None:
        """
        Sets whether an output follows its schedule.

        Parameters
        ----------
        output_id : int
            The number of the output.
        schedule_enabled : bool
            Whether the output follows the schedule.

        Raises
        ------
        InvalidParameterValueError
            schedule_enabled isn't a bool (5.x).
        CommunicationError
            The device returned no configuration for the output, as for an output it doesn't have (5.x). Firmware 2.x
            to 4.x raise InvalidSocketIndex for that.
        """
        pass

    @abstractmethod
    def set_output_schedule_by_name(self, output_id: int, schedule_name: str, *, enabled: bool | None = None) -> None:
        """
        Sets the schedule an output follows, by the schedule's name, and whether it follows it.

        Parameters
        ----------
        output_id : int
            The number of the output.
        schedule_name : str
            The name of the schedule.
        enabled : bool | None
            Whether the output follows the schedule. None keeps the state the device has.

        Raises
        ------
        ElementNotFound
            The device has no schedule with this name.
        CommunicationError
            The device returned no configuration for the output, as for an output it doesn't have (5.x). Firmware 2.x
            to 4.x raise InvalidSocketIndex for that.
        """
        pass

    # endregion

    # region Output Information

    @abstractmethod
    def get_output_data(self, output_id: int) -> dict[str, Any]:
        """
        Gets an output's configuration. Its state and measurements are in outputs.get_all_data().

        Parameters
        ----------
        output_id : int
            The number of the output.

        Returns
        -------
        dict[str, Any]
            On 5.x name, default (the power-up state), resetDelay, powerUpInterval, scheduleId and isScheduleActive,
            on 5.4.0 and newer groupId as well; {} for an output the device doesn't have.
        """
        pass

    @abstractmethod
    def get_outputs_data(self) -> list[dict[str, Any]]:
        """
        Gets the state and measurements of every output, on an NBUS master its clients' outputs too.

        Returns
        -------
        list[dict[str, Any]]
            On 5.x one dict per output: id, state ("on" or "off"), isScheduleActive and measure, the output's
            measurements. What the measurements are depends on the device model.

        Raises
        ------
        CommunicationError
            On 5.4.0 and newer, the reply lacks an output the device lists.
        """
        pass

    @abstractmethod
    def get_output_states(self) -> list[tuple[int, bool]]:
        """
        Gets whether each output is on.

        Returns
        -------
        list[tuple[int, bool]]
            (output number, True when on) for every output.
        """
        pass

    # endregion

    # region Output Groups
    # Firmware 5.4.0 and newer. Experimental until 5.4.0 is released: the methods may change or go with it, and the
    # first call of each warns with experimental.ExperimentalWarning.

    @abstractmethod
    def get_output_groups(self) -> list[dict[str, Any]]:
        """
        Lists the output groups. The device has OUTPUT_GROUP_COUNT (4) groups, 1 to 4; nothing creates or deletes
        one. Experimental: output groups came with firmware 5.4.0, which isn't released yet.

        Returns
        -------
        list[dict[str, Any]]
            One dict per group: id, name, outputs, a list of {"id": <output id>, "powerUpInterval": <milliseconds>},
            and the group's schedule as scheduleId (0 for none), scheduleName and scheduleOn.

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
        group_id : int
            The group, 1 to OUTPUT_GROUP_COUNT (4).

        Returns
        -------
        dict[str, Any]
            name, powerUpState (on, off or last), resetDelay (how long the group's short actions last, in
            milliseconds), outputs, a list of {"id": <output id>, "powerUpInterval": <milliseconds>}, and the group's
            schedule as scheduleId (0 for none) and isScheduleActive.

        Raises
        ------
        InvalidParameterValueError
            The group id is outside 1 to OUTPUT_GROUP_COUNT.
        FeatureNotSupported
            The firmware is older than 5.4.0.
        CommunicationError
            The device returned no settings for the group.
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
        group_id : int
            The group, 1 to OUTPUT_GROUP_COUNT (4).
        name : str | None
            The group's name.
        power_up_state : OutputPowerUpState | None
            OutputPowerUpState.ON, OFF or LAST, or the value as a string. Separate from the outputs' own power-up
            states.
        reset_delay : int | None
            How long the group's short actions last, in milliseconds, 100 to 4294967295; the firmware stores a delay
            above 2147483647 as 2147483647. Separate from the outputs' own reset delays.
        outputs : dict[int, int] | None
            Outputs to put into the group, each with its power-up interval in milliseconds, 0 to 4294967295; the
            firmware stores an interval above 2147483647 as 2147483647. Each moves in from the group it was in and
            gets that interval (powerUpInterval in outputs.get_data()). Outputs left out stay in the group; an output
            leaves with outputs.set_group_id(output_id, 0).

        Raises
        ------
        InvalidParameterValueError
            The group id is outside 1 to OUTPUT_GROUP_COUNT, the name isn't a string, the state isn't one of
            OutputPowerUpState, the reset delay or an interval isn't a whole number in range, or outputs isn't a dict
            of whole numbers.
        InvalidSocketIndex
            An output id the device doesn't have.
        FeatureNotSupported
            The firmware is older than 5.4.0.
        """
        pass

    @abstractmethod
    def set_output_group_id(self, output_id: int, group_id: int) -> None:
        """
        Puts an output into a group, or takes it out of every group with 0 (groupId in outputs.get_data()). Its
        power-up interval stays. Experimental: output groups came with firmware 5.4.0, which isn't released yet.

        Parameters
        ----------
        output_id : int
            The number of the output.
        group_id : int
            The group, 1 to OUTPUT_GROUP_COUNT (4), or 0 for no group.

        Raises
        ------
        InvalidParameterValueError
            The group id is outside 0 to OUTPUT_GROUP_COUNT.
        InvalidSocketIndex
            The device has no output with this number.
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
        group_id : int
            The group, 1 to OUTPUT_GROUP_COUNT (4).
        action : OutputAction
            OutputAction.ON, OFF, SHORT_ON or SHORT_OFF, or the value as a string.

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
        Switches an output group on or off: outputs.groups.set_action() with ON or OFF. Experimental: output groups
        came with firmware 5.4.0, which isn't released yet.

        Parameters
        ----------
        group_id : int
            The group, 1 to OUTPUT_GROUP_COUNT (4).
        state : bool
            True for on, False for off.

        Raises
        ------
        InvalidParameterValueError
            The group id is outside 1 to OUTPUT_GROUP_COUNT, or the state isn't a bool.
        FeatureNotSupported
            The firmware is older than 5.4.0.
        """
        pass

    @abstractmethod
    def set_output_group_schedule(self, group_id: int, schedule_id: int, *, enabled: bool | None = None) -> None:
        """
        Sets an output group's schedule, which switches the group's outputs while it runs. The outputs' own schedules
        are off while it does, and come back when it stops. Experimental: output groups came with firmware 5.4.0, which
        isn't released yet.

        Parameters
        ----------
        group_id : int
            The group, 1 to OUTPUT_GROUP_COUNT (4).
        schedule_id : int
            The id of the schedule, 0 for none.
        enabled : bool | None
            Whether the schedule runs. None keeps the state the device has.

        Raises
        ------
        InvalidParameterValueError
            The group id is outside 1 to OUTPUT_GROUP_COUNT, the schedule id isn't a whole number from 0 to
            4294967295, or enabled isn't a bool.
        FeatureNotSupported
            The firmware is older than 5.4.0.
        """
        pass

    @abstractmethod
    def set_output_group_schedule_by_name(
        self, group_id: int, schedule_name: str, *, enabled: bool | None = None
    ) -> None:
        """
        Sets an output group's schedule by the schedule's name: outputs.groups.set_schedule() with its id.
        Experimental: output groups came with firmware 5.4.0, which isn't released yet.

        Parameters
        ----------
        group_id : int
            The group, 1 to OUTPUT_GROUP_COUNT (4).
        schedule_name : str
            The name of the schedule.
        enabled : bool | None
            Whether the schedule runs. None keeps the state the device has.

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
    # or go with it, and the first call of each warns with experimental.ExperimentalWarning. A master lists its
    # clients' outputs and inputs after its own, and the output and input methods take their ids; output_count and
    # input_count stay the device's own.

    @abstractmethod
    def has_nbus(self) -> bool:
        """
        Checks whether the device has NBUS: firmware 5.4.0 or newer, a device made with it, and a hardware detection
        that found the line, as the web interface decides. Experimental: NBUS came with firmware 5.4.0, which isn't
        released yet.

        Returns
        -------
        bool
            True when the device has NBUS and its last hardware detection found the line (nbusSupport in
            system.get_info()), False otherwise, also before a detection has answered: nbus.detect_hardware() asks for
            one.
        """
        pass

    @abstractmethod
    def detect_nbus_hardware(self) -> bool | None:
        """
        Asks the device to detect whether its line input carries an NBUS line, and returns the answer it keeps.
        Experimental: NBUS came with firmware 5.4.0, which isn't released yet.

        The device answers the request at once and stores the result a few seconds later, so the method waits
        NBUS_HWDETECT_WAIT (4) seconds and then reads nbusSupport from system.get_info(). The answer is kept, also
        through a load of the defaults: after one that doesn't find the line, NBUS can't be enabled until a detection
        finds it. While the detection runs, have only the NBUS line on the line input (nbusLineInput in
        system.get_info()), nothing else such as a temperature sensor, and a line's master running it.

        Returns
        -------
        bool | None
            True when the device has found the line, False when its last detection didn't, None while no detection has
            answered.

        Raises
        ------
        DeviceError
            The device refused the detection: NBUS is enabled on it, an installation by button or a discover's call
            runs on the line, or another detection runs.
        FeatureNotSupported
            The firmware is older than 5.4.0.
        """
        pass

    @abstractmethod
    def get_nbus_settings(self) -> dict[str, Any]:
        """
        Gets the NBUS settings. Experimental: NBUS came with firmware 5.4.0, which isn't released yet.

        Returns
        -------
        dict[str, Any]
            enabled, nbusRole (master or slave) and maxOutputCount, which the device sets to 48 at every boot.

        Raises
        ------
        FeatureNotSupported
            The firmware is older than 5.4.0, or the device has no NBUS.
        """
        pass

    @abstractmethod
    def set_nbus_settings(self, *, enabled: bool | None = None, role: NbusRole | None = None) -> None:
        """
        Enables or disables NBUS and sets the device's role on the line. None keeps the value the device has. Making
        a master an enabled slave drops its clients with their outputs and inputs. Experimental: NBUS came with
        firmware 5.4.0, which isn't released yet.

        Every call restarts the device's NBUS, which applies the role, and saves the settings, without restarting the
        device. Enabled, the line runs at full speed; disabled, the device only listens for an installation, and a
        master drops the requests to its clients' outputs until it restarts. The device takes an enable only once its
        hardware detection has found the line, and otherwise sets NBUS back to disabled, so an enable is refused
        before sending until then (nbus.detect_hardware()). A disable is always sent.

        Parameters
        ----------
        enabled : bool | None
            True to enable NBUS.
        role : NbusRole | None
            NbusRole.MASTER or SLAVE, or the value as a string. A discover makes the devices it finds slaves itself.

        Raises
        ------
        InvalidParameterValueError
            enabled isn't a bool, or the role isn't one of NbusRole.
        FeatureNotSupported
            The firmware is older than 5.4.0, or the device has no NBUS. Also with enabled True while nbusSupport in
            system.get_info() isn't True: no hardware detection has answered yet, or the last didn't find the line.
            Nothing is sent.
        """
        pass

    @abstractmethod
    def discover_nbus_devices(self, timeout: float = NBUS_DISCOVER_TIMEOUT) -> list[dict[str, Any]]:
        """
        Calls the devices with NBUS disabled onto the line, searches the line for devices, adds the new ones to the
        device list with their outputs and inputs, and waits until they have reported them. Every device found becomes
        an enabled slave of this master, one with NBUS disabled that heard the call too, so don't discover on a line
        with devices that aren't to be its clients. Experimental: NBUS came with firmware 5.4.0, which isn't released
        yet.

        The call takes a few seconds, 10 at most. Meanwhile the master lists its clients Offline and refuses switching
        their outputs and a second discover. A device whose hardware detection didn't find the line doesn't hear the
        call (nbus.detect_hardware()). Nothing marks the end of the call or of the search, so the method waits
        NBUS_DISCOVER_CALL (5) seconds, reads the list again while a client is Offline, up to NBUS_DISCOVER_CALL_LIMIT
        (12) seconds after the request, waits NBUS_DISCOVER_SEARCH (2) seconds after the last read that found one, and
        then until the devices found have reported their outputs. A listed device that doesn't answer stays listed as
        Offline without its outputs and inputs; the first new device takes its place and its output ids.

        Parameters
        ----------
        timeout : float
            The most seconds the method waits, NBUS_DISCOVER_TIMEOUT (35) by default. The device saves the line when
            the devices found have reported their outputs, or after 30 s. A device still without outputs then is
            logged as a warning.

        Returns
        -------
        list[dict[str, Any]]
            The device list, as nbus.get_devices() gives it.

        Raises
        ------
        InvalidParameterValueError
            The timeout isn't a number of seconds, 0 or more.
        ProtocolNotEnabled
            NBUS isn't enabled on the device as master. A discover from a slave would take the line over.
        DeviceError
            The device refused the discover: while an installation by button runs on the line, while an earlier
            discover still calls the devices onto it, or when the master can't take the request.
        FeatureNotSupported
            The firmware is older than 5.4.0, or the device has no NBUS.
        """
        pass

    @abstractmethod
    def get_nbus_devices(self) -> list[dict[str, Any]]:
        """
        Lists the devices of the line a master runs: the master itself first, then its clients in line order.
        Experimental: NBUS came with firmware 5.4.0, which isn't released yet.

        Returns
        -------
        list[dict[str, Any]]
            One dict per device: deviceSN (its serial number, 12 hex digits), deviceName, brandModel, nbusRole,
            fwVersion, status (Online or Offline), outputFrom and outputTo (the master's ids of its first and last
            output, 0 without outputs), and outputs, a list of {"id": <the master's id of the output>, "name": <the
            master's name for it>}. The first dict is the device itself, with its own outputs, always Online, and
            its deviceSN in upper case; a client's is in lower case, and the methods that take a deviceSN take either
            case. Until a client has reported, deviceName reads "name" and fwVersion "fwVersion"; the firmware up to
            5.4.0 keeps the name and version a client had when it was first discovered. After the master booted with
            NBUS disabled, a client's dict has no outputFrom, outputTo or outputs. A slave, or a device without NBUS,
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
        device_sn : str
            The client's deviceSN, in any case and with or without separators.

        Raises
        ------
        InvalidParameterValueError
            device_sn isn't a string, or it is the device's own: the master stays in its list.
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
        device_sn : str
            The client's deviceSN, in any case and with or without separators.

        Raises
        ------
        InvalidParameterValueError
            device_sn isn't a string, or it is the device's own: system.locate() locates the device itself.
        ElementNotFound
            The master doesn't list the device.
        FeatureNotSupported
            The firmware is older than 5.4.0.
        """
        pass

    @abstractmethod
    def set_nbus_device_order(self, device_sns: list[str]) -> None:
        """
        Puts the clients in a new order; the master itself stays first in the device list. Their outputs move with them
        and get new ids, keeping their names, groups, schedules and delays; rules, PABs, watchdogs and the inputs don't
        follow. Experimental: NBUS came with firmware 5.4.0, which isn't released yet.

        Parameters
        ----------
        device_sns : list[str]
            Every client's deviceSN once, in the new order, each in any case and with or without separators.

        Raises
        ------
        InvalidParameterValueError
            device_sns isn't a list of strings naming every client once, or it names the device itself.
        ElementNotFound
            The master doesn't list one of the devices.
        FeatureNotSupported
            The firmware is older than 5.4.0.
        """
        pass

    @abstractmethod
    def set_nbus_device_group(self, device_sn: str, group_id: int) -> None:
        """
        Puts every output of a listed device, a client or the master itself, into an output group of the master, or
        takes them out of every group with 0 (groupId in outputs.get_data()). A client's own groups stay. Experimental:
        NBUS came with firmware 5.4.0, which isn't released yet.

        Parameters
        ----------
        device_sn : str
            The deviceSN of a client, or the device's own for the master's own outputs, in any case and with or
            without separators.
        group_id : int
            The group, 1 to OUTPUT_GROUP_COUNT (4), or 0 for no group.

        Raises
        ------
        InvalidParameterValueError
            device_sn isn't a string, or the group id is outside 0 to OUTPUT_GROUP_COUNT.
        ElementNotFound
            The master doesn't list the device. A slave doesn't list itself.
        DeviceError
            With the code `ConfigNotApplied`: the device answered OK and an output of the device named isn't in the
            group.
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
        list[dict[str, Any]]
            One dict per output of the master: id, and slaveId, deviceName and deviceSN of the client it belongs to,
            which are 0, None and None for the master's own outputs. Empty on a device without NBUS.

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
        Gets the device's Wi-Fi settings.

        Returns
        -------
        dict[str, Any]
            The Wi-Fi settings in the device's own form.

        Raises
        ------
        FeatureNotSupported
            On firmware 2.x to 4.x, the device has no Wi-Fi.
        """
        pass

    @abstractmethod
    def set_wifi_settings(self, ssid: str, password: str) -> None:
        """
        Connects the device to a Wi-Fi network.

        Parameters
        ----------
        ssid : str
            The name of the network, which can be a hidden one.
        password : str
            The network's password; an empty one connects to an open network.

        Raises
        ------
        FeatureNotSupported
            On firmware 2.x to 4.x, the device has no Wi-Fi.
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
        Gives the device a static address on its Wi-Fi network. On 5.x None keeps the value the device has, and on
        DHCP address, net_mask and gateway are needed; firmware 2.x to 4.x needs every argument.

        Parameters
        ----------
        address : str | None
            The device's IPv4 address.
        net_mask : str | None
            The network mask.
        gateway : str | None
            The gateway's IPv4 address.
        dns_server : str | None
            The DNS server's address.
        hostname : str | None
            The device's name on the network, set on firmware 2.x to 4.x only. Firmware 5.x has no setting for it and
            ignores it with a warning; from 5.4.0 the hostname follows the device name, set with system.rename().

        Raises
        ------
        InvalidParameterValueError
            The device is on DHCP and address, net_mask or gateway is None. On firmware 2.x to 4.x, any argument is
            None.
        CommunicationError
            The device returned no Wi-Fi configuration; nothing is sent (5.x).
        FeatureNotSupported
            On firmware 2.x to 4.x, the device has no Wi-Fi.
        """
        pass

    # endregion

    @abstractmethod
    def import_config(self, file: str | os.PathLike[str] | io.BufferedIOBase | io.TextIOBase, **kwargs: Any) -> None:
        """
        Imports a configuration to the device from a JSON file. On 5.x the device restarts with it, and the method
        logs in again once it is back, over HTTPS or HTTP and on the port the configuration sets the web server to.

        Parameters
        ----------
        file : str | os.PathLike[str] | io.BufferedIOBase | io.TextIOBase
            The path of the JSON configuration, or the configuration as a file opened in binary or text mode.
        **kwargs : Any
            On 5.x: username and password to log in with afterwards, for a configuration with other credentials.
            login=False returns without logging in. On firmware 2.x to 4.x: sleep_time, the seconds to wait for the
            device's restart.

        Raises
        ------
        InvalidParameterValueError
            The file isn't a path or a file object, or doesn't hold a JSON object (5.x). Nothing is sent.
        PermissionError
            On firmware 2.x to 4.x and 5.1.x, the logged-in user lacks the can_alter_settings privilege.
        CommunicationError
            The device wasn't back within CONFIG_IMPORT_RESTART_TIMEOUT (90) seconds, longer on Wi-Fi or over HTTPS
            (5.x).
        FeatureNotSupported
            On firmware 5.1.x over HTTPS, which takes the upload over HTTP only. Nothing is sent.
        """
        pass

    @abstractmethod
    def export_config(self, save_file: str | None = None) -> dict[str, Any]:
        """
        Exports the device's configuration, and saves it to a JSON file if one is given.

        Parameters
        ----------
        save_file : str | None
            The path of the file to save the configuration to. None only returns it.

        Returns
        -------
        dict[str, Any]
            The configuration in the firmware's own export form, which system.import_config() takes back:
            {"config": {<group>: ...}} on 5.1.x, {<group>: {<group>: ...}} on 5.2.x and newer.
        """
        pass

    @abstractmethod
    def update_firmware(self, file: str | os.PathLike[str] | io.BufferedIOBase) -> "NETIODevice":
        """
        Uploads a firmware package to the device, which updates itself and restarts. Returns the new device object,
        to use in place of this one.

        On 5.x the method waits until the device is back, up to FIRMWARE_UPLOAD_RESTART_TIMEOUT (180) seconds after
        the upload, longer on Wi-Fi or over HTTPS, and logs this object out. It returns normally when the device comes
        back with the firmware it had: compare the new object's system.get_version_detailed() when that matters.

        Parameters
        ----------
        file : str | os.PathLike[str] | io.BufferedIOBase
            The path of the firmware package, or the package as a file opened in binary mode.

        Returns
        -------
        NETIODevice
            The device object for the updated firmware. NetioManager creates it anew, and it can be of another class
            than this one.

        Raises
        ------
        TypeError
            On firmware 5.2.x and newer, the file isn't a path or a file opened in binary mode.
        PermissionError
            On firmware 2.x to 4.x and 5.1.x, the logged-in user lacks the can_alter_settings privilege.
        CommunicationError
            The device refused the upload or didn't come back in time (5.x), or the device object has no NetioManager
            to create the new one with, which is checked only after the upload.
        FeatureNotSupported
            On firmware 5.1.x over HTTPS, which takes the upload over HTTP only. Nothing is sent.
        """
        pass

    @abstractmethod
    def rename_device(self, device_name: str) -> None:
        """
        Renames the device. From firmware 5.4.0 the hostname follows the device name: spaces become hyphens, only ASCII
        letters, digits, '-' and '_' are kept, at most 32 characters; a name with nothing usable leaves the hostname as
        it was.

        Parameters
        ----------
        device_name : str
            The device's new name, 1 to 64 characters on 5.x.

        Raises
        ------
        InvalidParameterValueError
            The name isn't a string of 1 to 64 characters (5.x).
        """
        pass

    @abstractmethod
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
        """
        Sets the system settings. None keeps the value the device has.

        Parameters
        ----------
        device_name : str | None
            The device's name, 1 to 64 characters on 5.x firmware.
        port : int | None
            The web server's port on firmware 2.x to 4.x. Firmware 5.x sets it with network.set_server_settings(), so
            there it is ignored with a warning.
        periodic_restart : bool | None
            Whether the device restarts periodically.
        restart_period : int | None
            How often the device restarts, in minutes, 10 to 4294967295 on 5.x firmware, which stores a period above
            2147483647 as 2147483647. It can be set while the periodic restart is off.
        syslog_enable : bool | None
            Whether the device sends its log to a syslog server. On 5.x firmware a syslog change is stored at once
            but takes effect only after a restart.
        syslog_server : str | None
            The address of the syslog server: an IPv4 address, or empty, on 5.x firmware, which takes no hostname.
        syslog_port : int | None
            The UDP port of the syslog server, 1 to 65535.

        Raises
        ------
        InvalidParameterValueError
            A value is of the wrong type or outside these limits (5.x firmware). Nothing is read or sent.
        CommunicationError
            The device returned no configuration; nothing is sent (5.x).
        NotImplementedError
            On firmware 2.x to 4.x, a syslog argument isn't None.
        """
        pass

    @abstractmethod
    def get_system_settings(self) -> dict[str, Any]:
        """
        Gets the system settings: the device name, the periodic restart and, on 5.x firmware, the syslog settings,
        the ones system.set_settings() changes.

        Returns
        -------
        dict[str, Any]
            The system settings in the device's own form, on 5.x firmware the fields of system/config.

        Raises
        ------
        CommunicationError
            The device returned no system settings (5.x).
        """
        pass

    @abstractmethod
    def get_system_info(self) -> dict[str, Any]:
        """
        Gets the device's information: its serial number, its firmware, and the outputs, inputs and network interfaces
        it has.

        Returns
        -------
        dict[str, Any]
            The device's system/info on 5.x, with fwVersion, fwRevision, deviceSN, outputCount, inputCount,
            wifiSupport and ethSupport among its fields. From 5.4.0 also nbusSupport, True or False as the last NBUS
            hardware detection found the line or not, None before one has answered (nbus.detect_hardware()), and
            nbusLineInput, the input an NBUS line runs on.
        """
        pass

    @abstractmethod
    def get_uptime(self) -> int:
        """
        Gets how long the device has been running since its last start.

        Returns
        -------
        int
            The uptime in seconds; 0 when the device's reply holds none (5.x).
        """
        pass

    @abstractmethod
    def reset_power_consumption_counters(self) -> None:
        """
        Resets the consumption counters of every metered output. An NBUS master's clients' outputs are left out: the
        firmware can't reset their counters from the master.
        """
        pass

    @abstractmethod
    def reset_output_consumption_counter(self, output_id: int) -> None:
        """
        Resets one output's consumption counters. The firmware can't reset an NBUS client's output from the master.

        Parameters
        ----------
        output_id : int
            The number of the output.

        Raises
        ------
        InvalidSocketIndex
            The device has no output with this number.
        DeviceError
            The output is an NBUS client's, which the device refuses.
        """
        pass

    @abstractmethod
    def reset_global_consumption_counter(self) -> None:
        """
        Resets the consumption counter of all outputs together (energy and reverseEnergy in
        measurement.get_global()). The outputs' own counters stay; measurement.reset_counters() resets those.
        """
        pass

    @abstractmethod
    def set_periodic_restart(self, *, enable: bool | None = None, restart_period: int | None = None) -> None:
        """
        Turns the periodic restart on or off and sets its period: system.set_settings() with these two. None keeps
        the value the device has.

        Parameters
        ----------
        enable : bool | None
            Whether the device restarts periodically.
        restart_period : int | None
            How often the device restarts, in minutes, 10 to 4294967295 on 5.x firmware, which stores a period above
            2147483647 as 2147483647.

        Raises
        ------
        InvalidParameterValueError
            A value is of the wrong type or outside these limits (5.x firmware).
        CommunicationError
            The device returned no configuration; nothing is sent (5.x).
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
        Gets the logged-in user's configuration. Firmware 5.x refuses it to a user with only can_login.

        Returns
        -------
        dict[str, Any]
            The user's configuration in the device's own form, on 5.x with its name and privileges; {} when the
            device returns none.

        Raises
        ------
        UnauthorizedError
            The device refused the request (5.x).
        """
        pass

    @abstractmethod
    def get_users(self) -> dict[str, Any]:
        """
        Gets the users on the device. Firmware 5.4.0 refuses the list to a user with only can_login.

        Returns
        -------
        dict[str, Any]
            A dict keyed by username. On 5.x firmware the values only hold the name; users.get_privileges() gives a
            user's privileges.

        Raises
        ------
        UnauthorizedError
            The device refused the request (5.4.0).
        """
        pass

    @abstractmethod
    def get_user_privileges(self, username: str) -> list[str]:
        """
        Gets a user's privileges.

        Parameters
        ----------
        username : str
            The user's name, as users.get_all() lists it.

        Returns
        -------
        list[str]
            The privileges the user has, such as "can_login".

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
        new_password : str
            The new password.
        """
        pass

    @abstractmethod
    def change_user_password(self, username: str, old_password: str, new_password: str) -> None:
        """
        Changes the password of a user. Requires the can_alter_users privilege. When the user is the logged-in one,
        the password the device object uses to log in again is changed as well.

        Parameters
        ----------
        username : str
            The user whose password changes.
        old_password : str
            The user's current password. Firmware 2.x to 4.x needs it; 5.x firmware doesn't ask for it and it isn't
            used there.
        new_password : str
            The new password.

        Raises
        ------
        ElementNotFound
            The user doesn't exist on the device (5.x firmware).
        """
        pass

    @abstractmethod
    def create_user(self, username: str, password: str, privileges: list[str] | None = None) -> None:
        """
        Creates a user. On 5.x it returns once users.get_all() lists the new user.

        Parameters
        ----------
        username : str
            The new user's name.
        password : str
            The new user's password.
        privileges : list[str] | None
            The new user's privileges. None or an empty list gives the user only can_login; on firmware 2.x to 4.x
            an empty list gives no privileges. On 5.x firmware the possible privileges are the ones in
            constants.USER_PRIVILEGES: "can_alter_rules", "can_alter_settings", "can_alter_users", "can_login",
            "can_control_outputs", "can_alter_outputs", "can_view_settings", "can_alter_devices", "can_view_history",
            "can_control_user_buttons", "can_browse_logs" and "can_use_tunnels". On firmware 2.x to 4.x the library
            accepts the same ones without can_alter_devices, can_view_history and can_control_user_buttons.

        Raises
        ------
        InvalidParameterValueError
            A privilege is not one of the possible ones (5.x firmware; 2.x to 4.x raise ValueError).
        ElementAlreadyExists
            A user with this username already exists (5.x firmware).
        CommunicationError
            users.get_all() didn't list the user within USER_LIST_SYNC_TIMEOUT (3) seconds (5.x).
        """
        pass

    @abstractmethod
    def remove_user(self, username: str) -> None:
        """
        Removes a user. Requires the can_alter_users privilege. Log out the user's open sessions first: firmware 5.3.3
        and 5.4.0 don't handle a request from the session of a user that was removed.

        On 5.x it returns once users.get_all() no longer lists the user.

        Parameters
        ----------
        username : str
            The user to remove.

        Raises
        ------
        ElementNotFound
            The user doesn't exist on the device (5.x firmware).
        CommunicationError
            users.get_all() still listed the user USER_LIST_SYNC_TIMEOUT (3) seconds later (5.x).
        """
        pass

    @abstractmethod
    def set_user_privileges(self, username: str, privileges: list[str]) -> None:
        """
        Replaces the privileges of an existing user. Requires the can_alter_users privilege.

        Parameters
        ----------
        username : str
            The user whose privileges change.
        privileges : list[str]
            The complete new list of privileges, as for users.create(). Privileges that are not in the list are taken
            away, so an empty list leaves the user without any, including can_login.

        Raises
        ------
        InvalidParameterValueError
            A privilege is not one of the possible ones.
        ElementNotFound
            The user doesn't exist on the device.
        CommunicationError
            The device returned no configuration; nothing is sent (5.x).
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
            The user whose privilege changes.
        privilege : str
            The privilege to change, one of those users.create() takes.
        state : bool
            True grants the privilege, False takes it away.

        Raises
        ------
        InvalidParameterValueError
            The privilege is not one of the possible ones, or the state isn't a bool.
        ElementNotFound
            The user doesn't exist on the device.
        CommunicationError
            The device returned no configuration; nothing is sent (5.x).
        """
        pass

    # endregion

    # region Protocols

    @abstractmethod
    def get_active_protocols(self) -> list[int]:
        """
        Lists the M2M protocols that are enabled, by their ids: 103 XML, 104 JSON, 105 URL API, 106 Telnet, 107
        Modbus, 108 MQTT, 109 Netio Push and 110 SNMP. NETIO Cloud isn't listed on 5.x.

        Returns
        -------
        list[int]
            The ids of the enabled protocols; empty when none is.
        """
        pass

    @abstractmethod
    def get_supported_protocols(self) -> list[int]:
        """
        Lists the M2M protocols the device has, by the ids protocols.get_active() uses.

        Returns
        -------
        list[int]
            The ids of the protocols the device has.
        """
        pass

    # region NETIO Cloud

    @abstractmethod
    def set_cloud_state(self, state: bool) -> None:
        """
        Enables or disables NETIO Cloud. After disabling a Cloud that was connected, restart the device before enabling
        it again: firmware 5.4.0 doesn't handle the Cloud enabled again without a restart.

        After enabling, it waits CLOUD_DEFAULT_CONNECTION_WAIT (10) seconds, about the time the device takes to
        connect; it doesn't check that it did (5.x).

        Parameters
        ----------
        state : bool
            True enables NETIO Cloud, False disables it.

        Raises
        ------
        InvalidParameterValueError
            The state isn't a bool (5.x).
        """
        pass

    @abstractmethod
    def get_cloud_state(self) -> dict[str, Any]:
        """
        Gets the state of NETIO Cloud on the device.

        Returns
        -------
        dict[str, Any]
            On 5.x, among others, enabled, status and email: the account the device is registered to, or
            CLOUD_NOT_ADDED ("NOT ADDED"). On firmware 2.x to 4.x the device's whole reply.
        """
        pass

    @abstractmethod
    def set_on_premise(self, url: str) -> None:
        """
        Sets an on-premise NETIO Cloud server for the device, then waits CLOUD_ACTION_COMMUNICATION_DELAY (3) seconds,
        about the time the device takes to contact it; it doesn't check that it did (5.x).

        Parameters
        ----------
        url : str
            The server's host name; the device builds the address it registers at from it.
        """
        pass

    @abstractmethod
    def register_to_cloud(self, token: str) -> None:
        """
        Registers the device to NETIO Cloud, then waits CLOUD_ACTION_COMMUNICATION_DELAY (3) seconds, about the time
        the device takes to contact it; it doesn't check that it did (5.x).

        Parameters
        ----------
        token : str
            The registration token from the NETIO Cloud account.
        """
        pass

    @abstractmethod
    def remove_from_cloud(self) -> None:
        """
        Removes the device from NETIO Cloud, as the web interface's "Remove device" button does. NETIO Cloud has to be
        enabled and MQTT and Netio Push disabled, and the Cloud disabled afterwards: firmware 5.4.0 doesn't handle a
        Cloud left enabled after a remove.

        Returns once the device reads as not registered, at once for a device that isn't. Disable the Cloud right
        after with protocols.cloud.set_state(False). After a second remove, such as a retry after CommunicationError,
        wait about 20 s before disabling, or restart the device instead: firmware 5.4.0 doesn't handle a disable while
        the Cloud reconnects after it.

        Raises
        ------
        CommunicationError
            The device still reads as registered CLOUD_REMOVE_TIMEOUT (30) seconds after the request, as it does when
            the Cloud is disabled or MQTT or Netio Push enabled: the device then answers without removing anything.
        """
        pass

    # endregion

    # region URLAPI
    @abstractmethod
    def get_urlapi_state(self) -> dict[str, Any]:
        """
        Gets the URL API's settings.

        Returns
        -------
        dict[str, Any]
            The URL API's settings in the device's own form.
        """
        pass

    @abstractmethod
    def set_urlapi_state(
        self,
        protocol_enabled: bool | None = None,
        *,
        write_enable: bool | None = None,
        write_password: str | None = None,
    ) -> None:
        """
        Sets the URL API's settings. None keeps the value the device has on 5.x; firmware 2.x to 4.x needs every
        argument.

        Parameters
        ----------
        protocol_enabled : bool | None
            Whether the URL API is enabled.
        write_enable : bool | None
            Whether the API's write part is enabled. The URL API has no read-only part, unlike JSON or XML.
        write_password : str | None
            The password of the write part.

        Raises
        ------
        InvalidParameterValueError
            On firmware 2.x to 4.x, an argument is None.
        CommunicationError
            The device returned no configuration; nothing is sent (5.x).
        """
        pass

    # endregion

    # region Modbus
    @abstractmethod
    def get_modbus_state(self) -> dict[str, Any]:
        """
        Gets the Modbus API's settings.

        Returns
        -------
        dict[str, Any]
            The Modbus API's settings in the device's own form.
        """
        pass

    @abstractmethod
    def set_modbus_state(
        self,
        protocol_enabled: bool | None = None,
        port: int | None = None,
        *,
        ip_filter_enabled: bool | None = None,
        ip_from: str | None = None,
        ip_to: str | None = None,
    ) -> None:
        """
        Sets the Modbus API's settings. None keeps the value the device has on 5.x; firmware 2.x to 4.x needs
        protocol_enabled, and takes port 502 and the IP filter off for None.

        Parameters
        ----------
        protocol_enabled : bool | None
            Whether the Modbus API is enabled.
        port : int | None
            The port the API listens on.
        ip_filter_enabled : bool | None
            Whether only the addresses from ip_from to ip_to may use the API.
        ip_from : str | None
            The first address of the range.
        ip_to : str | None
            The last address of the range.

        Raises
        ------
        InvalidParameterValueError
            On firmware 2.x to 4.x, protocol_enabled is None.
        CommunicationError
            The device returned no configuration; nothing is sent (5.x).
        """
        pass

    # endregion

    # region MQTT

    @abstractmethod
    def upload_mqtt_client_key(self, key: str) -> None:
        """
        Uploads the private key of the device's MQTT client certificate, used when clientcert is true. Upload it with
        MQTT disabled.

        The device uses the MQTT files only with clientcert true in the MQTT configuration, from its next SET; a
        reconnect keeps the files it had. Before firmware 5.4.0, the client certificate file has to be at least as
        long as the CA file.

        Parameters
        ----------
        key : str
            The private key, as PEM text.

        Raises
        ------
        InvalidParameterValueError
            On 5.x firmware, the text isn't one unencrypted private key as PEM of at most 8192 bytes. Nothing is
            sent.
        FeatureNotSupported
            On firmware 2.x to 4.x.
        """
        pass

    @abstractmethod
    def upload_mqtt_client_certificate(self, cert: str) -> None:
        """
        Uploads the device's MQTT client certificate, used when clientcert is true. Upload it with MQTT disabled.

        The device uses the MQTT files only with clientcert true in the MQTT configuration, from its next SET; a
        reconnect keeps the files it had. Before firmware 5.4.0, the client certificate file has to be at least as
        long as the CA file.

        Parameters
        ----------
        cert : str
            The client certificate, as PEM text.

        Raises
        ------
        InvalidParameterValueError
            On 5.x firmware, the text isn't one certificate as PEM of at most 8192 bytes. Nothing is sent.
        FeatureNotSupported
            On firmware 2.x to 4.x.
        """
        pass

    @abstractmethod
    def upload_mqtt_ca_certificate(self, ca: str) -> None:
        """
        Uploads the CA certificate the device checks its MQTT broker against when clientcert is true. Upload it with
        MQTT disabled.

        The device uses the MQTT files only with clientcert true in the MQTT configuration, from its next SET; a
        reconnect keeps the files it had. Before firmware 5.4.0, the client certificate file has to be at least as
        long as the CA file.

        Parameters
        ----------
        ca : str
            The CA certificate, or several, as PEM text.

        Raises
        ------
        InvalidParameterValueError
            On 5.x firmware, the text isn't one or more certificates as PEM of at most 8192 bytes together. Nothing
            is sent.
        FeatureNotSupported
            On firmware 2.x to 4.x.
        """
        pass

    @abstractmethod
    def get_mqttflex_state(self) -> dict[str, Any]:
        """
        Gets whether MQTT is enabled and its configuration.

        Returns
        -------
        dict[str, Any]
            enable and config, the MQTT configuration as a dict; {} when the device returns none.

        Raises
        ------
        CommunicationError
            The device returned a configuration that isn't JSON.
        FeatureNotSupported
            On firmware 2.x to 4.x.
        """
        pass

    @abstractmethod
    def set_mqttflex_state(self, state: bool | None = None, config: dict[str, Any] | None = None) -> None:
        """
        Enables or disables MQTT and sets its configuration. None keeps what the device has.

        Parameters
        ----------
        state : bool | None
            Whether MQTT is enabled.
        config : dict[str, Any] | None
            The MQTT configuration.

        Raises
        ------
        InvalidParameterValueError
            The configuration is one the firmware doesn't apply or handle, such as a missing `broker` key, an event
            without `type` or a subscribe entry without `action`, or it is longer than 8192 bytes as JSON. Nothing is
            sent.
        DeviceError
            With the code `ConfigNotApplied`: the device answered OK and doesn't hold the configuration that was sent,
            or MQTT is enabled but not running. The message says which, with the reason from the device's log when
            the user may read it.
        CommunicationError
            The device returned no configuration to send back with a state alone, and nothing is sent; or the device
            didn't answer, or the connection dropped after the request went out, which usually means the device
            restarted on it, as it can when a large configuration is set while MQTT runs: disable MQTT first. Firmware
            up to 5.4.0 doesn't answer a configuration longer than 7418 characters. The request isn't sent a second
            time.
        FeatureNotSupported
            On firmware 2.x to 4.x.
        """
        pass

    # endregion

    # region JSON
    @abstractmethod
    def get_json_api_state(self) -> dict[str, Any]:
        """
        Gets the JSON API's settings.

        Returns
        -------
        dict[str, Any]
            The JSON API's settings in the device's own form.
        """
        pass

    @abstractmethod
    def set_json_api_state(
        self,
        protocol_enabled: bool | None = None,
        *,
        read_enable: bool | None = None,
        write_enable: bool | None = None,
        read_auth: tuple[str, str] | None = None,
        write_auth: tuple[str, str] | None = None,
    ) -> None:
        """
        Sets the JSON API's settings. None keeps the value the device has; firmware 2.x to 4.x needs
        protocol_enabled.

        Parameters
        ----------
        protocol_enabled : bool | None
            Whether the JSON API is enabled.
        read_enable : bool | None
            Whether the read-only part is enabled, with its own credentials.
        write_enable : bool | None
            Whether the read-write part is enabled, independently of the read-only part.
        read_auth : tuple[str, str] | None
            (username, password) of the read-only part.
        write_auth : tuple[str, str] | None
            (username, password) of the read-write part.

        Raises
        ------
        InvalidParameterValueError
            On firmware 2.x to 4.x, protocol_enabled is None.
        CommunicationError
            The device returned no configuration; nothing is sent (5.x).
        """
        pass

    @abstractmethod
    def get_json(self, json_auth: tuple[str, str]) -> dict[str, Any]:
        """
        Reads the device's status through the JSON API, on firmware older than 5.1.0.

        Parameters
        ----------
        json_auth : tuple[str, str]
            (username, password) of the JSON API's read-only or read-write part.

        Returns
        -------
        dict[str, Any]
            The device's status as the JSON API gives it.

        Raises
        ------
        ProtocolNotEnabled
            The JSON API is disabled.
        requests.RequestException
            The device answered with an error, such as for refused credentials, or didn't answer.
        NotImplementedError
            On firmware 5.1.0 and newer: the library doesn't read their JSON API yet.
        """
        pass

    # endregion

    @abstractmethod
    def get_netio_push_api_state(self) -> dict[str, Any]:
        """
        Gets Netio Push's settings.

        Returns
        -------
        dict[str, Any]
            Netio Push's settings in the device's own form; before firmware 5.4.0 without the push format.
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
        Sets Netio Push's settings. None keeps the value the device has; firmware 2.x to 4.x needs protocol_enabled.
        The device executes the receiver's reply as JSON API commands, also with the JSON API disabled.

        The device sends its status to the URL every period and, from firmware 5.4.0, when an output's current moves
        by more than delta; before 5.4.0 it pushes on its period only, and always as JSON. Firmware 5.3.3 doesn't
        handle a receiver that refuses the push or doesn't answer: keep it up while Netio Push is enabled.

        Parameters
        ----------
        protocol_enabled : bool | None
            Whether Netio Push is enabled.
        url : str | None
            Where the device pushes to, at most 64 characters with any credentials in it.
        push_protocol : PushProtocol | str | None
            The format, PushProtocol.JSON or XML, or the name in lower or upper case; firmware 5.4.0 and newer use
            it. None doesn't send the format, and the device keeps its own.
        delta : int | None
            The change of an output's current, in mA, that makes the device push (5.4.0 and newer).
        period : int | None
            The push period in seconds. Firmware 5.4.0 pushes at most every 10 s, also with a shorter period.

        Raises
        ------
        InvalidParameterValueError
            push_protocol isn't one of PushProtocol (5.x). On firmware 2.x to 4.x, protocol_enabled is None.
        CommunicationError
            The device returned no configuration; nothing is sent (5.x).
        """
        pass

    @abstractmethod
    def get_snmp_api_state(self) -> dict[str, Any]:
        """
        Gets the SNMP settings.

        Returns
        -------
        dict[str, Any]
            The SNMP settings in the device's own form.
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
        """Sends the SNMP settings of one version, for protocols.snmp.set_v1_2_state() and set_v3_state()."""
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
        Sets SNMP to version 1 and 2c, with its settings. None keeps the value the device has; firmware 2.x to 4.x
        needs protocol_enabled.

        Every call switches the device to these versions, also from version 3. The settings take effect after the
        device's next restart. Disabling SNMP restarts the device, and the method doesn't wait for it.

        Parameters
        ----------
        protocol_enabled : bool | None
            Whether SNMP is enabled.
        location : str | None
            The device's location, as SNMP reports it. Needed on a device that has never saved its SNMP settings, and
            always on 5.1.x, which doesn't report it: None raises KeyError there.
        community_read : str | None
            The read community.
        community_write : str | None
            The write community.

        Raises
        ------
        InvalidParameterValueError
            On firmware 2.x to 4.x, protocol_enabled is None.
        CommunicationError
            The device returned no configuration; nothing is sent (5.x).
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
        Sets SNMP to version 3, with its settings. None keeps the value the device has; firmware 2.x to 4.x needs
        protocol_enabled.

        Every call switches the device to version 3, also from versions 1 and 2c. The settings take effect after the
        device's next restart. Disabling SNMP restarts the device, and the method doesn't wait for it. On 5.x the
        authentication and privacy settings are sent at every security level; on firmware 2.x to 4.x only those the
        level uses.

        Parameters
        ----------
        protocol_enabled : bool | None
            Whether SNMP is enabled.
        location : str | None
            The device's location, as SNMP reports it. Needed on a device that has never saved its SNMP settings, and
            always on 5.1.x, which doesn't report it: None raises KeyError there.
        security_name : str | None
            The user name of SNMP version 3.
        security_level : SnmpSecurityLevel | str | None
            SnmpSecurityLevel.AUTH_PRIV, AUTH_NO_PRIV or NO_AUTH_NO_PRIV, or the value as a string ("authPriv",
            "authNoPriv" or "noAuthNoPriv").
        auth_protocol : SnmpAuthProtocol | str | None
            The authentication protocol, SnmpAuthProtocol.MD5 or SHA, or the value as a string. Firmware before 5.4.0
            authenticates with SHA also when MD5 is set.
        auth_key : str | None
            The authentication key.
        priv_protocol : SnmpPrivProtocol | str | None
            The privacy (encryption) protocol, SnmpPrivProtocol.AES or DES, or the value as a string.
        priv_key : str | None
            The privacy key.

        Raises
        ------
        InvalidParameterValueError
            The security level or a protocol isn't one of its choices (5.x). On firmware 2.x to 4.x,
            protocol_enabled is None.
        CommunicationError
            The device returned no configuration; nothing is sent (5.x).
        """

    @abstractmethod
    def netio_push_api_push_now(self) -> None:
        """
        Makes the device push its status now (firmware 2.x to 4.x).

        Raises
        ------
        ProtocolNotEnabled
            Netio Push is disabled.
        FeatureNotSupported
            On firmware 5.1.0 and newer, which can't push on demand. It pushes on its period, and from 5.4.0 also
            when an output's current changes.
        """
        pass

    @abstractmethod
    def get_telnet_api_state(self) -> dict[str, Any]:
        """
        Gets the Telnet API's settings.

        Returns
        -------
        dict[str, Any]
            The Telnet API's settings in the device's own form.
        """
        pass

    @abstractmethod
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
        """
        Sets the Telnet API's settings. None keeps the value the device has; firmware 2.x to 4.x needs
        protocol_enabled.

        Parameters
        ----------
        protocol_enabled : bool | None
            Whether the Telnet API is enabled.
        port : int | None
            The port the API listens on.
        read_enabled : bool | None
            Whether the read-only part is enabled.
        read_auth : tuple[str, str] | None
            (username, password) of the read-only part.
        write_enabled : bool | None
            Whether the read-write part is enabled.
        write_auth : tuple[str, str] | None
            (username, password) of the read-write part.

        Raises
        ------
        InvalidParameterValueError
            On firmware 2.x to 4.x, protocol_enabled is None.
        CommunicationError
            The device returned no configuration; nothing is sent (5.x).
        """
        pass

    # region XML
    @abstractmethod
    def get_xml_api_state(self) -> dict[str, Any]:
        """
        Gets the XML API's settings.

        Returns
        -------
        dict[str, Any]
            The XML API's settings in the device's own form.
        """
        pass

    @abstractmethod
    def set_xml_api_state(
        self,
        protocol_enabled: bool | None = None,
        *,
        read_enable: bool | None = None,
        write_enable: bool | None = None,
        read_auth: tuple[str, str] | None = None,
        write_auth: tuple[str, str] | None = None,
    ) -> None:
        """
        Sets the XML API's settings. None keeps the value the device has on 5.x; firmware 2.x to 4.x needs every
        argument.

        Parameters
        ----------
        protocol_enabled : bool | None
            Whether the XML API is enabled.
        read_enable : bool | None
            Whether the read-only part is enabled, with its own credentials.
        write_enable : bool | None
            Whether the read-write part is enabled, independently of the read-only part.
        read_auth : tuple[str, str] | None
            (username, password) of the read-only part.
        write_auth : tuple[str, str] | None
            (username, password) of the read-write part.

        Raises
        ------
        InvalidParameterValueError
            On firmware 2.x to 4.x, an argument is None.
        CommunicationError
            The device returned no configuration; nothing is sent (5.x).
        """
        pass

    @abstractmethod
    def get_xml(self, xml_auth: tuple[str, str]) -> Element:
        """
        Reads the device's status through the XML API, on firmware older than 5.1.0.

        Parameters
        ----------
        xml_auth : tuple[str, str]
            (username, password) of the XML API's read-only or read-write part.

        Returns
        -------
        Element
            The root element of the device's status as the XML API gives it.

        Raises
        ------
        ProtocolNotEnabled
            The XML API is disabled.
        CommunicationError
            The device answered with an error, such as for refused credentials.
        requests.RequestException
            The device didn't answer.
        NotImplementedError
            On firmware 5.1.0 and newer: the library doesn't read their XML API yet.
        """
        pass

    # endregion

    # endregion

    @abstractmethod
    def get_rules(self) -> list[dict[str, Any]]:
        """
        Lists the rules, enabled or disabled.

        Returns
        -------
        list[dict[str, Any]]
            One dict per rule; on 5.x its name and enabled. rules.get() gives a rule's configuration.
        """
        pass

    @abstractmethod
    def get_enabled_rules(self) -> list[dict[str, Any]]:
        """
        Lists the enabled rules.

        Returns
        -------
        list[dict[str, Any]]
            The enabled rules, as rules.get_all() lists them.
        """
        pass

    @abstractmethod
    def get_disabled_rules(self) -> list[dict[str, Any]]:
        """
        Lists the disabled rules.

        Returns
        -------
        list[dict[str, Any]]
            The disabled rules, as rules.get_all() lists them.
        """
        pass

    @abstractmethod
    def get_rule_by_name(self, rule_name: str) -> dict[str, Any]:
        """
        Gets a rule by its name.

        Parameters
        ----------
        rule_name : str
            The name of the rule.

        Returns
        -------
        dict[str, Any]
            On 5.x the rule's name, enabled and config, the config parsed into a dict; on firmware 2.x to 4.x the
            rule as rules.get_all() lists it.

        Raises
        ------
        ElementNotFound
            There is no rule of that name.
        """
        pass

    @abstractmethod
    def create_rule(self, name: str, config: dict[str, Any], *, enable: bool) -> None:
        """
        Creates a rule. Returns once the device lists it, at least BLOCK_CREATE_SETTLE (1) second after the device's
        answer.

        Parameters
        ----------
        name : str
            The rule's name, 1 to 15 bytes as UTF-8 (15 ASCII characters) without "/".
        config : dict[str, Any]
            The rule's configuration with its "conditions", "filters" and "actions", in the format of the "config" that
            rules.get() returns. "conditions" and "actions" are required, and the config takes at most 1024 bytes as
            JSON.
        enable : bool
            Whether the rule is enabled once it's created.

        Raises
        ------
        ElementAlreadyExists
            A rule of that name exists.
        InvalidParameterValueError
            enable isn't a bool, the name or the config is outside the limits above.
        CommunicationError
            The device didn't list the new rule within BLOCK_LISTED_TIMEOUT (5) seconds.
        """
        pass

    @abstractmethod
    def set_rule(self, name: str, *, enabled: bool | None = None, config: dict[str, Any] | None = None) -> None:
        """
        Changes an existing rule: enables or disables it, or replaces its configuration. None keeps the value the
        device has. A rule can't be renamed.

        Parameters
        ----------
        name : str
            The name of the rule.
        enabled : bool | None
            Whether the rule is enabled.
        config : dict[str, Any] | None
            The rule's configuration, as for rules.create().

        Raises
        ------
        ElementNotFound
            There is no rule of that name.
        InvalidParameterValueError
            enabled isn't a bool, or config is outside the limits of rules.create().
        """
        pass

    @abstractmethod
    def delete_rule_by_name(self, name: str) -> None:
        """
        Deletes a rule by its name, and returns once the device no longer lists it. The firmware up to 5.4.0 doesn't
        handle a delete within about 10 s of the rule's last change or action, or of another delete.

        Parameters
        ----------
        name : str
            The name of the rule.

        Raises
        ------
        ElementNotFound
            There is no rule of that name.
        CommunicationError
            The device still lists the rule 5 s after it answered the delete.
        """
        pass

    @abstractmethod
    def get_watchdogs(self) -> list[dict[str, Any]]:
        """
        Lists the watchdogs, enabled or disabled.

        Returns
        -------
        list[dict[str, Any]]
            One dict per watchdog; on 5.x its name and enabled. watchdogs.get() gives a watchdog's configuration.
        """
        pass

    @abstractmethod
    def get_enabled_watchdogs(self) -> list[dict[str, Any]]:
        """
        Lists the enabled watchdogs.

        Returns
        -------
        list[dict[str, Any]]
            The enabled watchdogs, as watchdogs.get_all() lists them.
        """
        pass

    @abstractmethod
    def get_disabled_watchdogs(self) -> list[dict[str, Any]]:
        """
        Lists the disabled watchdogs.

        Returns
        -------
        list[dict[str, Any]]
            The disabled watchdogs, as watchdogs.get_all() lists them.
        """
        pass

    @abstractmethod
    def get_watchdog_by_name(self, watchdog_name: str) -> dict[str, Any]:
        """
        Gets a watchdog by its name.

        Parameters
        ----------
        watchdog_name : str
            The name of the watchdog.

        Returns
        -------
        dict[str, Any]
            On 5.x the watchdog's name, enabled and config, the config parsed into a dict; on firmware 2.x to 4.x the
            watchdog as watchdogs.get_all() lists it.

        Raises
        ------
        ElementNotFound
            There is no watchdog of that name.
        """
        pass

    @abstractmethod
    def create_watchdog(self, name: str, config: dict[str, Any], *, enable: bool) -> None:
        """
        Creates a watchdog. Returns once the device lists it, at least BLOCK_CREATE_SETTLE (1) second after the
        device's answer.

        Parameters
        ----------
        name : str
            The watchdog's name, 1 to 15 bytes as UTF-8 (15 ASCII characters) without "/".
        config : dict[str, Any]
            The watchdog's configuration, such as "target", "pingInterval", "timeout" and "maxRestarts", in the format
            of the "config" that watchdogs.get() returns. "target", "pingInterval", "maxTimeouts", "timeToReboot" and
            "maxRestarts" are required, and the config takes at most 1024 bytes as JSON.
        enable : bool
            Whether the watchdog is enabled once it's created.

        Raises
        ------
        ElementAlreadyExists
            A watchdog of that name exists.
        InvalidParameterValueError
            enable isn't a bool, the name or the config is outside the limits above.
        CommunicationError
            The device didn't list the new watchdog within BLOCK_LISTED_TIMEOUT (5) seconds.
        """
        pass

    @abstractmethod
    def set_watchdog(self, name: str, *, enabled: bool | None = None, config: dict[str, Any] | None = None) -> None:
        """
        Changes an existing watchdog: enables or disables it, or replaces its configuration. None keeps the value the
        device has. A watchdog can't be renamed.

        Parameters
        ----------
        name : str
            The name of the watchdog.
        enabled : bool | None
            Whether the watchdog is enabled.
        config : dict[str, Any] | None
            The watchdog's configuration, as for watchdogs.create().

        Raises
        ------
        ElementNotFound
            There is no watchdog of that name.
        InvalidParameterValueError
            enabled isn't a bool, or config is outside the limits of watchdogs.create().
        """
        pass

    @abstractmethod
    def delete_watchdog_by_name(self, name: str) -> None:
        """
        Deletes a watchdog by its name, and returns once the device no longer lists it. The firmware up to 5.4.0
        doesn't handle a delete within about 10 s of the watchdog's last change or action, or of another delete.

        Parameters
        ----------
        name : str
            The name of the watchdog.

        Raises
        ------
        ElementNotFound
            There is no watchdog of that name.
        CommunicationError
            The device still lists the watchdog 5 s after it answered the delete.
        """
        pass

    @abstractmethod
    def get_schedules(self) -> list[dict[str, Any]]:
        """
        Lists the schedules.

        Returns
        -------
        list[dict[str, Any]]
            One dict per schedule; on 5.x its name and id. schedules.get() gives a schedule's intervals.
        """
        pass

    @abstractmethod
    def create_schedule(self, name: str, intervals: list[dict[str, Any]]) -> None:
        """
        Creates a schedule. Returns once the device lists it, at least BLOCK_CREATE_SETTLE (1) second after the
        device's answer.

        Parameters
        ----------
        name : str
            The schedule's name, 1 to 15 bytes as UTF-8 (15 ASCII characters) without "/".
        intervals : list[dict[str, Any]]
            The intervals in which the schedule is active, each with "from" (0 to 86399) and "to" (0 to 86400) in
            seconds since midnight and the days "mon" to "sun" as booleans. At least one: the firmware up to 5.4.0
            doesn't handle a schedule without intervals.

        Raises
        ------
        ElementAlreadyExists
            A schedule of that name exists.
        InvalidParameterValueError
            The name or an interval is outside the limits above.
        CommunicationError
            The device didn't list the new schedule within BLOCK_LISTED_TIMEOUT (5) seconds.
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
        intervals : list[dict[str, Any]]
            The intervals, as for schedules.create(): "from" and "to" in seconds since midnight and the days "mon" to
            "sun" as booleans, at least one.

        Raises
        ------
        ElementNotFound
            There is no schedule of that name.
        InvalidParameterValueError
            An interval is outside the limits of schedules.create().
        """
        pass

    @abstractmethod
    def get_schedule_by_name(self, schedule_name: str) -> dict[str, Any]:
        """
        Gets a schedule by its name.

        Parameters
        ----------
        schedule_name : str
            The name of the schedule.

        Returns
        -------
        dict[str, Any]
            The schedule's configuration in the device's own form, with its name and intervals.

        Raises
        ------
        ElementNotFound
            There is no schedule of that name.
        """
        pass

    @abstractmethod
    def get_schedule_id(self, schedule_name: str) -> int:
        """
        Gets a schedule's id by its name.

        Parameters
        ----------
        schedule_name : str
            The name of the schedule.

        Returns
        -------
        int
            The schedule's id.

        Raises
        ------
        ElementNotFound
            There is no schedule of that name.
        """
        pass

    @abstractmethod
    def get_schedule_names(self) -> list[str]:
        """
        Lists the schedules' names.

        Returns
        -------
        list[str]
            The names of the schedules.
        """
        pass

    @abstractmethod
    def get_active_schedules(self) -> list[dict[str, Any]]:
        """
        Gets the schedules that are active now: those with an interval that covers the device's local time, whether or
        not an output uses them.

        Returns
        -------
        list[dict[str, Any]]
            The active schedules, as schedules.get_all() lists them.
        """
        pass

    @abstractmethod
    def delete_schedule(self, schedule_id: int) -> None:
        """
        Deletes a schedule by its id. On firmware 5.1.0 and newer it returns once the device no longer lists it.

        Parameters
        ----------
        schedule_id : int
            The id of the schedule.

        Raises
        ------
        ElementNotFound
            There is no schedule with this id.
        CommunicationError
            The delete failed on firmware 2.x to 5.0.x, or on firmware 5.1.0 and newer the device still lists the
            schedule 5 s after it answered the delete.
        """
        pass

    @abstractmethod
    def delete_schedule_by_name(self, schedule_name: str) -> None:
        """
        Deletes a schedule by its name. On firmware 5.1.0 and newer it returns once the device no longer lists it.

        Parameters
        ----------
        schedule_name : str
            The name of the schedule.

        Raises
        ------
        ElementNotFound
            There is no schedule of that name.
        CommunicationError
            The delete failed on firmware 2.x to 5.0.x, or on firmware 5.1.0 and newer the device still lists the
            schedule 5 s after it answered the delete.
        """

    @abstractmethod
    def get_system_log(self) -> list[dict[str, Any]]:
        """
        Gets the device's log.

        Returns
        -------
        list[dict[str, Any]]
            One dict per entry: {"timestamp": ..., "type": ..., "message": ...}.
        """
        pass

    @abstractmethod
    def clear_system_log(self) -> None:
        """
        Clears the device's log.
        """
        pass

    @abstractmethod
    def get_pabs(self) -> list[dict[str, Any]]:
        """
        Lists the PABs, enabled or disabled.

        Returns
        -------
        list[dict[str, Any]]
            One dict per PAB; on 5.x its name and enabled. pabs.get() gives a PAB's configuration.
        """
        pass

    @abstractmethod
    def get_pab_by_name(self, pab_name: str) -> dict[str, Any]:
        """
        Gets a PAB by its name.

        Parameters
        ----------
        pab_name : str
            The name of the PAB.

        Returns
        -------
        dict[str, Any]
            On 5.x the PAB's name, enabled and config, the config parsed into a dict; on firmware 2.x to 4.x the
            PAB as pabs.get_all() lists it.

        Raises
        ------
        ElementNotFound
            There is no PAB of that name.
        """
        pass

    @abstractmethod
    def get_enabled_pabs(self) -> list[dict[str, Any]]:
        """
        Lists the enabled PABs.

        Returns
        -------
        list[dict[str, Any]]
            The enabled PABs, as pabs.get_all() lists them.
        """
        pass

    @abstractmethod
    def get_disabled_pabs(self) -> list[dict[str, Any]]:
        """
        Lists the disabled PABs.

        Returns
        -------
        list[dict[str, Any]]
            The disabled PABs, as pabs.get_all() lists them.
        """
        pass

    @abstractmethod
    def create_pab(self, name: str, config: dict[str, Any], *, enable: bool) -> None:
        """
        Creates a PAB. Returns once the device lists it, at least BLOCK_CREATE_SETTLE (1) second after the device's
        answer.

        Parameters
        ----------
        name : str
            The PAB's name, 1 to 15 bytes as UTF-8 (15 ASCII characters) without "/".
        config : dict[str, Any]
            The PAB's configuration, such as "type", "source", "lowerBound" and "upperBound", in the format of the
            "config" that pabs.get() returns. "type" is "RANGE", "ZONES" or "DAYLIGHT"; RANGE needs "source",
            "lowerBound", "upperBound" and "timeHysteresis", ZONES "source", "thresholds" and "timeHysteresis". The
            config takes at most 1024 bytes as JSON.
        enable : bool
            Whether the PAB is enabled once it's created.

        Raises
        ------
        ElementAlreadyExists
            A PAB of that name exists.
        InvalidParameterValueError
            enable isn't a bool, the name or the config is outside the limits above.
        CommunicationError
            The device didn't list the new PAB within BLOCK_LISTED_TIMEOUT (5) seconds. A source the device doesn't
            have raises it too; firmware 5.4.0 stores such a PAB anyway and lists it after the next restart, unless
            another PAB change comes first.
        """
        pass

    @abstractmethod
    def set_pab(self, name: str, *, enabled: bool | None = None, config: dict[str, Any] | None = None) -> None:
        """
        Changes an existing PAB: enables or disables it, or replaces its configuration. None keeps the value the
        device has. A PAB can't be renamed, and the firmware up to 5.4.0 doesn't handle a change of its "source": delete
        the PAB and create it again instead.

        Parameters
        ----------
        name : str
            The name of the PAB.
        enabled : bool | None
            Whether the PAB is enabled.
        config : dict[str, Any] | None
            The PAB's configuration, as for pabs.create().

        Raises
        ------
        ElementNotFound
            There is no PAB of that name.
        InvalidParameterValueError
            enabled isn't a bool, or config is outside the limits of pabs.create().
        """
        pass

    @abstractmethod
    def delete_pab_by_name(self, pab_name: str) -> None:
        """
        Deletes a PAB by its name, and returns once the device no longer lists it. The firmware up to 5.4.0 doesn't
        handle a delete within about 10 s of the PAB's last change, or of another delete.

        Parameters
        ----------
        pab_name : str
            The name of the PAB.

        Raises
        ------
        ElementNotFound
            There is no PAB of that name.
        CommunicationError
            The device still lists the PAB 5 s after it answered the delete.
        """
        pass

    @abstractmethod
    def upload_https_private_key(self, keyfile: str) -> None:
        """
        Uploads the private key of the device's HTTPS server, a PEM file. Upload the matching certificate with
        network.upload_https_certificate() as well.

        The device reads its HTTPS key and certificate only when the HTTPS server starts, at boot. Restart the device
        after uploading both, with system.reset() on firmware 5.2.0 and newer. Until then an HTTPS server that is
        already running keeps the old key and certificate.

        Parameters
        ----------
        keyfile : str
            Path of the PEM file with the private key.

        Raises
        ------
        FeatureNotSupported
            On firmware older than 5.1.0.
        InvalidParameterValueError
            The file is empty, larger than 8192 bytes, or doesn't hold one unencrypted private key as PEM. Nothing is
            sent.
        """
        pass

    @abstractmethod
    def upload_https_certificate(self, certfile: str) -> None:
        """
        Uploads the certificate of the device's HTTPS server, a PEM file. It has to match the private key uploaded with
        network.upload_https_private_key().

        The device reads its HTTPS key and certificate only when the HTTPS server starts, at boot. Restart the device
        after uploading both, with system.reset() on firmware 5.2.0 and newer. Until then an HTTPS server that is
        already running keeps the old key and certificate.

        Parameters
        ----------
        certfile : str
            Path of the PEM file with the certificate.

        Raises
        ------
        FeatureNotSupported
            On firmware older than 5.1.0.
        InvalidParameterValueError
            The file is empty, larger than 8192 bytes, or doesn't hold certificates as PEM. Nothing is sent.
        """
        pass

    @abstractmethod
    def get_version_revision(self) -> str:
        """
        Gets the revision of the firmware, which identifies its build.

        Returns
        -------
        str
            The revision, 8 hexadecimal characters such as "a744a4ec".
        """
        pass

    @abstractmethod
    def get_input_list(self) -> dict[str, Any]:
        """
        Gets the device's inputs, on an NBUS master its clients' inputs too.

        Returns
        -------
        dict[str, Any]
            The inputs as the device sends them: {"items": [...]}, each with id, name, state, s0Counter, temperature,
            temperatureUnit and, from firmware 5.2.0 on, humidity. Without a sensor the temperature is 999.0 and the
            humidity 999.
        """
        pass

    @abstractmethod
    def get_input_data(self, input_id: int) -> dict[str, Any]:
        """
        Gets one input.

        Parameters
        ----------
        input_id : int
            The number of the input.

        Returns
        -------
        dict[str, Any]
            The input's item of inputs.get_all().

        Raises
        ------
        InvalidSocketIndex
            The device has no input with this number.
        """
        pass

    @abstractmethod
    def rename_input(self, input_id: int, name: str) -> None:
        """
        Renames an input (name in inputs.get_data()).

        Parameters
        ----------
        input_id : int
            The number of the input.
        name : str
            The input's new name.

        Raises
        ------
        InvalidParameterValueError
            The name isn't a string.
        InvalidSocketIndex
            The device has no input with this number.
        CommunicationError
            The device returned no configuration; nothing is sent (5.x).
        """
        pass

    @abstractmethod
    def set_input_temperature_unit(self, input_id: int, unit: TemperatureUnit) -> None:
        """
        Sets the unit the input's temperature is reported in (temperatureUnit in inputs.get_data()).

        Parameters
        ----------
        input_id : int
            The number of the input.
        unit : TemperatureUnit
            TemperatureUnit.CELSIUS or FAHRENHEIT, or the value as a string ("C" or "F").

        Raises
        ------
        InvalidParameterValueError
            The unit isn't one of TemperatureUnit.
        InvalidSocketIndex
            The device has no input with this number.
        CommunicationError
            The device returned no configuration; nothing is sent (5.x).
        """
        pass

    @abstractmethod
    def get_system_datetime(self) -> dict[str, Any]:
        """
        Gets the device's clock and its settings.

        Returns
        -------
        dict[str, Any]
            ntpEnabled, ntpServer, timezone, and time, the device's local time in seconds since the epoch; {} when the
            device returns none.
        """
        pass

    @abstractmethod
    def set_system_datetime(
        self,
        *,
        ntp_enabled: bool | None = None,
        ntp_server: str | None = None,
        timezone: str | None = None,
        time: int | None = None,
    ) -> None:
        """
        Sets the device's clock, time zone and NTP synchronization. None keeps the value the device has, except for
        time: the device needs a time with every change, so None sends the time read just before, which sets the
        clock back by the time between the read and the SET.

        A change of time zone takes effect after the device's next restart.

        Parameters
        ----------
        ntp_enabled : bool | None
            Whether the device synchronizes its clock with an NTP server.
        ntp_server : str | None
            The NTP server to synchronize with, such as "pool.ntp.org", at most 128 characters on 5.x firmware.
        timezone : str | None
            The time zone's name, such as "Europe/Prague". On 5.x firmware one of constants.TIMEZONES, from 5.3.0 also
            of constants.TIMEZONES_SINCE_5_3: the firmware keeps another name and doesn't apply it.
        time : int | None
            The device's local time in seconds since the epoch, 0 to 4294967295 on 5.x firmware.

        Raises
        ------
        InvalidParameterValueError
            A value is of the wrong type or outside these limits (5.x firmware). Nothing is read or sent.
        CommunicationError
            The device returned no configuration; nothing is sent (5.x).
        """
        pass

    @abstractmethod
    def system_reset(self) -> None:
        """
        Restarts the device, waits until it is reachable again, about 15 s after the request, and logs in again
        with the same credentials. A reset sent on a connection the device had already dropped is sent again.

        Raises
        ------
        CommunicationError
            The device didn't restart, or didn't come back within SYSTEM_RESET_TIMEOUT (60) seconds, longer on Wi-Fi
            or over HTTPS.
        FeatureNotSupported
            On firmware 5.1.x, which can't be restarted over the WebSocket API. That came with 5.2.0.
        """
        pass

    @abstractmethod
    def load_defaults(self) -> None:
        """
        Resets the device to its factory default configuration, which restarts it and resets its network settings: a
        device on Wi-Fi drops off the network. Afterwards the device has only the user admin, with the password admin.

        Waits until the device is back and logs in as admin with that password; the device object uses these
        credentials from then on. The device restarts twice: once to load the defaults, and once more when it marks
        itself installed after getting a network address. This method returns after both.

        A device that had a static IP address can come back at another address,
        and logging back in then fails; a device on Wi-Fi loses its Wi-Fi settings and stays off the network until
        someone sets them up again. The device comes back with its HTTP server on port 80 and HTTPS switched off, so a
        device object connected over HTTPS or on another port switches to HTTP on port 80.

        Raises
        ------
        UnauthorizedError
            The device refused the request for the logged-in user.
        DeviceError
            The device refused the request for another reason.
        CommunicationError
            The device didn't come back within LOAD_DEFAULTS_TIMEOUT (180) seconds, or came back with its old users,
            so the defaults weren't loaded.
        AuthError
            The device came back but refused admin with the default password.
        """
        pass

    @abstractmethod
    def get_ethernet_settings(self) -> dict[str, Any]:
        """
        Gets the Ethernet settings.

        Returns
        -------
        dict[str, Any]
            mac, networkMode ("dhcp" or "static"), ip, netmask, gateway and dns; {} when the device returns none.
        """
        pass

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
        Sets the Ethernet settings, DHCP or a static address, and the device restarts on the change. None keeps the
        value the device has; switching from DHCP to a static address needs ip, netmask and gateway.

        The method sends the settings on every call and doesn't wait for the restart, and after a change of address
        the device object can't reach the device any more.

        Parameters
        ----------
        network_mode : NetworkMode | str | None
            NetworkMode.DHCP or STATIC, or "dhcp" or "static".
        ip : str | None
            The device's IPv4 address.
        netmask : str | None
            The network mask.
        gateway : str | None
            The gateway's IPv4 address.
        dns : str | None
            The DNS server's address.

        Raises
        ------
        InvalidParameterValueError
            network_mode isn't one of NetworkMode, or ip, netmask or gateway is missing for a switch to a static
            address.
        CommunicationError
            The device returned no configuration; nothing is sent (5.x).
        """
        pass

    @abstractmethod
    def get_ethernet_status(self) -> dict[str, Any]:
        """
        Gets the state of the Ethernet connection.

        Returns
        -------
        dict[str, Any]
            The Ethernet status in the device's own form.
        """
        pass

    @abstractmethod
    def get_wifi_status(self) -> dict[str, Any]:
        """
        Gets the state of the Wi-Fi connection.

        Returns
        -------
        dict[str, Any]
            The Wi-Fi status in the device's own form.
        """
        pass

    @abstractmethod
    def get_server_settings(self) -> dict[str, Any]:
        """
        Gets which web server the device runs and its ports.

        Returns
        -------
        dict[str, Any]
            httpEnable, httpPort, httpsEnable and httpsPort; {} when the device returns none.
        """
        pass

    @abstractmethod
    def set_server_settings(
        self,
        *,
        http_enable: bool | None = None,
        http_port: int | None = None,
        https_enable: bool | None = None,
        https_port: int | None = None,
    ) -> None:
        """
        Sets which web server the device runs, HTTP or HTTPS, and their ports; any change restarts the device. Switch
        to HTTPS only after uploading a key and certificate: without them the device runs no web server at all.

        The device runs one of the servers, not both: enabling one disables the other. Arguments left at None keep the
        device's current values, and settings the device already has aren't sent, so they don't restart it. The key
        and certificate go to the device with network.upload_https_private_key() and
        network.upload_https_certificate().

        This method waits until the device is back and logs in again, over HTTPS after a switch to HTTPS and over HTTP
        after a switch back, and on the new port after a change of the port of the server in use, which takes 15 to 25
        seconds. The device object keeps that scheme and port (use_https, port).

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
            The device returned no configuration, and nothing is sent; or the device wasn't back within
            WEB_SERVER_RESTART_TIMEOUT (60) seconds, longer on Wi-Fi or over HTTPS.
        """
        pass

    @abstractmethod
    def get_global_measurement(self) -> dict[str, Any]:
        """
        Gets the device's measurements of all outputs together.

        Returns
        -------
        dict[str, Any]
            The measurements in the device's own form, such as energy and reverseEnergy; which ones depends on the
            device model. {} when the device returns none.
        """
        pass

    @abstractmethod
    def get_outputs_list(self) -> list[dict[str, Any]]:
        """
        Lists the outputs with their types and schedules, on an NBUS master its clients' outputs too. Their states
        are in outputs.get_states().

        Returns
        -------
        list[dict[str, Any]]
            One dict per output: id, socketType, name, scheduleId, scheduleName and scheduleOn, on 5.4.0 and newer
            groupId as well; [] when the device returns none.
        """
        pass

    @abstractmethod
    def get_firmware_updates_list(self) -> list[dict[str, Any]]:
        """
        Has the device check the NETIO update server for newer firmware, like "Check for update" in the web interface,
        and waits for the answer, which takes a few seconds. NETIO Cloud doesn't have to be enabled for it.

        An answer younger than FIRMWARE_LIST_CACHE_TIME (120) seconds is reused instead of checking again, also by
        firmware.is_update_available() and firmware.update_online(). When a check fails after an earlier one
        succeeded, the device keeps the earlier answer, and this returns it.

        Returns
        -------
        list[dict[str, Any]]
            The newer firmware the server offers, each a dict with name, version, downloadUrl (including the low-level
            system), downloadUrlNoMcu (the device firmware only) and releaseNoteEn. An empty list when there is no
            newer firmware.

        Raises
        ------
        CommunicationError
            The device got no answer from the update server, none within FIRMWARE_LIST_TIMEOUT (60) seconds, or lists
            an offer without its version or links, which the message names (5.x firmware).
        FeatureNotSupported
            The firmware is older than 5.1.0. There the NETIO Cloud starts online updates, and the device can't check
            for them itself.
        """
        pass

    @abstractmethod
    def is_update_available(self) -> bool:
        """
        Has the device check the NETIO update server for newer firmware through firmware.get_updates(), which takes a
        few seconds. The answer is reused for FIRMWARE_LIST_CACHE_TIME (120) seconds, so firmware.update_online() right
        after this doesn't check again.

        Returns
        -------
        bool
            True when the server offers newer firmware, which firmware.update_online() installs.

        Raises
        ------
        CommunicationError
            The device got no answer from the update server, none within FIRMWARE_LIST_TIMEOUT (60) seconds, or lists
            an offer without its version or links.
        FeatureNotSupported
            The firmware is older than 5.1.0.
        """
        pass

    @abstractmethod
    def update_firmware_online(
        self, *, include_low_level_system: bool = False, version: str | None = None
    ) -> "NETIODevice":
        """
        Updates the device to firmware the NETIO update server offers, like "Update device firmware" in the web
        interface, and waits until the device runs it. Returns the new device object, to use in place of this one.

        The device downloads the firmware itself and restarts. This takes a few minutes, and the device can't be
        reached in between. A failed download restarts the device as well. The device may try again after that
        restart, ONLINE_UPDATE_ATTEMPTS (3) attempts in all; when it doesn't start another attempt within
        ONLINE_UPDATE_RETRY_WAIT (60) seconds, the update counts as failed.

        Parameters
        ----------
        include_low_level_system : bool
            Also update the low-level system (the MCU firmware), like "Update incl. low-level system" in the web
            interface.
        version : str | None
            The version to install, such as "5.3.2": the first word of a version firmware.get_updates() lists, such
            as "5.3.2 29f4e889 (1.57)". Only firmware the server offers is installed. None installs the newest one on
            offer.

        Returns
        -------
        NETIODevice
            The device object for the updated firmware. NetioManager creates it anew, and it can be of another class
            than this one. When no version is requested and the server offers no newer firmware, nothing is updated
            and this object is returned.

        Raises
        ------
        ElementNotFound
            The server doesn't offer the requested version. Nothing is sent to start an update.
        CommunicationError
            The device didn't start the update, came back from a failed attempt and didn't start another, didn't run
            the new firmware after its last attempt, or not within ONLINE_UPDATE_TIMEOUT (900) seconds; or the device
            object has no NetioManager to create the new one with, which is checked only after the update.
        FeatureNotSupported
            The firmware is older than 5.1.0. There the NETIO Cloud starts online updates, not the device.
        """
        pass

    @abstractmethod
    def update_firmware_incl_low_level_online(self, version: str | None = None) -> "NETIODevice":
        """
        Updates the device and its low-level system (the MCU firmware) to firmware the NETIO update server offers, like
        "Update incl. low-level system" in the web interface. Returns the new device object, to use in place of this
        one. A shortcut for firmware.update_online(include_low_level_system=True), which documents the rest.

        Parameters
        ----------
        version : str | None
            The version to install, as for firmware.update_online(). None installs the newest one on offer.

        Returns
        -------
        NETIODevice
            The device object for the updated firmware, or this object when no version is requested and the server
            offers no newer firmware.

        Raises
        ------
        ElementNotFound
            The server doesn't offer the requested version. Nothing is sent to start an update.
        CommunicationError
            As for firmware.update_online().
        FeatureNotSupported
            The firmware is older than 5.1.0.
        """
        pass

    @abstractmethod
    def get_system_lock(self) -> dict[str, Any]:
        """
        Gets the device's system lock, which it sets while it talks to the update server or NETIO Cloud and during a
        firmware update. The lock is for the web interface's dialog: the device still answers other requests.

        Returns
        -------
        dict[str, Any]
            op ("lock" or "unlock"), and while locked the reason, such as "Communicating with cloud server", and
            timeoutMs; {} when the device returns none.
        """
        pass

    @abstractmethod
    def get_system_notifications(self) -> list[dict[str, Any]]:
        """
        Gets the notifications the device shows in its web interface.

        Returns
        -------
        list[dict[str, Any]]
            The notifications in the device's own form; empty when the device has none.
        """
        pass
