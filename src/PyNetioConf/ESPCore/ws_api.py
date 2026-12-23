"""
The WebSocket API of firmware 5.x: the login, requests and their replies, file uploads in chunks, and the events of
subscribed topics.
"""

import base64
import hashlib
import json
import logging
import math
import random
from collections.abc import Callable, Generator
from dataclasses import dataclass
from functools import partial
from io import BufferedIOBase
from time import monotonic, perf_counter, sleep, time
from typing import Any, NamedTuple, cast

from PyNetioConf.constants import (
    HTTPS_DELAY_FACTOR,
    LATENCY_DELAY_STEPS,
    UPLOAD_CHUNK_PAUSE,
    UPLOAD_CHUNK_TIMEOUT,
    WIFI_DELAY_FACTOR,
    WS_EXECUTION_DELAY,
    WS_RECONNECT_INTERVAL,
    WS_RECONNECT_TIMEOUT,
)

from ..exceptions import AuthError, CommunicationError, DeviceError, UnauthorizedError
from ..netio_device import NETIODevice
from .ws_transport import Connection, WebSocketClosedError, WebSocketTimeoutError

logger = logging.getLogger(__name__)

# Major and minor of the first firmware that reads a topic with GET; older firmware reads with SUBSCRIBE
GET_READS_FROM = (5, 4)
# The request that restarts the device, which ends the connection without a reply
RESET_TOPIC = "system/reset"


def _check_reply(reply: dict[str, Any], host: str, ws_type: str, topic: str | None) -> None:
    """
    Raises DeviceError when the device answered the request with an error, UnauthorizedError for the code
    Unauthorized. A reply without a status passes: only firmware 5.4.0 is checked to send one on every reply.
    """
    status = reply.get("status")
    if status is None or status == "OK":
        return
    error: dict[str, Any] = reply.get("error") or {}
    code = str(error.get("code", status))
    message = str(error.get("message", "")).rstrip(" :")
    if code == "Unauthorized":
        raise UnauthorizedError(host, ws_type, topic, code, message)
    raise DeviceError(host, ws_type, topic, code, message)


class Event(NamedTuple):
    """What a device sent unasked about a topic it was subscribed to: the topic's data as it then was."""

    topic: str | None
    data: Any
    received: float  # time.monotonic() when it came
    time: float  # time.time() when it came


def _store_event(device: NETIODevice, message: dict[str, Any], received: float) -> None:
    """Adds an EVENT to the device's event queue, which drops its oldest when full, and wakes who waits for one."""
    event = Event(message.get("topic"), message.get("data"), received, time() - (monotonic() - received))
    with device._event_condition:
        if len(device._event_queue) == device._event_queue.maxlen:
            device._events_dropped += 1
        device._event_queue.append(event)
        device._event_condition.notify_all()


def _sort_message(device: NETIODevice, message: str | bytes, received: float) -> bool:
    """The connection's sorter: keeps an EVENT for the device's event queue, leaves everything else to the requests."""
    try:
        parsed = json.loads(message)
    except ValueError:
        return False
    if not isinstance(parsed, dict) or parsed.get("type") != "EVENT":
        return False
    _store_event(device, cast(dict[str, Any], parsed), received)
    return True


def connection_opened(device: NETIODevice) -> None:
    """
    For every new connection of a device: has it hand its events to the device's event queue as they come, and forgets
    the subscriptions, which the device held for the connection before it.
    """
    if device.ws is not None:
        device.ws.set_sorter(partial(_sort_message, device))
    if device._subscriptions:
        logger.debug(f"The subscriptions of {device.host} ended with its connection: {sorted(device._subscriptions)}")
        device._subscriptions.clear()


def _events(device: NETIODevice, topic: str | None = None, since: float | None = None) -> list[Event]:
    """
    Returns the events in the device's queue, the oldest first: those of topic received at or after since (a
    time.monotonic() value); None for either doesn't filter by it.
    """
    with device._event_condition:
        return [
            event
            for event in device._event_queue
            if (topic is None or event.topic == topic) and (since is None or event.received >= since)
        ]


def _clear_events(device: NETIODevice) -> None:
    """Empties the device's event queue."""
    with device._event_condition:
        device._event_queue.clear()


def _wait_for_event(
    device: NETIODevice,
    topic: str,
    timeout: float,
    match: Callable[[Event], bool] | None = None,
    since: float | None = None,
) -> Event | None:
    """
    Waits for an event of a topic the device is subscribed to (_raw_request() with SUBSCRIBE) and returns it, or None
    when none came within timeout seconds. An event carries the topic's data as it was then, which can still be the
    state before a change: say with match which event counts, or read the topic afterwards.

    Parameters
    ----------
    device : NETIODevice
        The device whose event queue is read.
    topic : str
        The topic the event has to be of.
    timeout : float
        How long to wait, in seconds.
    match : Callable[[Event], bool] | None
        Whether an event counts. None for any event of the topic.
    since : float | None
        The time.monotonic() from which an event counts, for one that may come before this call, such as a mark taken
        before the request that causes it. None for the time of the call.

    Returns
    -------
    Event | None
        The first event that counts, None when none came within timeout.
    """
    start = monotonic() if since is None else since
    deadline = monotonic() + timeout
    with device._event_condition:
        while True:
            for event in device._event_queue:
                if event.received >= start and event.topic == topic and (match is None or match(event)):
                    return event
            remaining = deadline - monotonic()
            if remaining <= 0:
                return None
            device._event_condition.wait(remaining)


def _receive(ws: Connection, req_id: int, host: str, device: NETIODevice | None = None) -> dict[str, Any]:
    """
    Reads the connection until the reply to request req_id comes, and returns it. Another request's reply, such as a
    late one or an UNSUBSCRIBE's, is passed over and kept in the device's queues. An EVENT the connection's reader
    didn't take, which is one that came before connection_opened(), goes to the device's event queue here.

    Parameters
    ----------
    ws : Connection
        The connection to read.
    req_id : int
        The reqId of the request whose reply is awaited.
    host : str
        The device's host, for the log.
    device : NETIODevice | None
        The device whose queues keep the other messages; None drops them.

    Returns
    -------
    dict[str, Any]
        The reply, parsed from JSON.

    Raises
    ------
    WebSocketTimeoutError
        The reply didn't come within the connection's timeout, counted from the call, whatever else came.
    WebSocketClosedError
        The connection is closed.
    """
    timeout = ws.gettimeout()
    deadline = None if timeout is None else monotonic() + timeout
    while True:
        message = ws.recv(deadline)
        logger.debug(f"Received response from {host} with payload {message}")
        reply: dict[str, Any] = json.loads(message)
        if reply.get("type") == "EVENT":
            if device is not None:
                _store_event(device, reply, monotonic())
            continue
        if device is not None:
            (device._pong_queue if reply.get("type") == "PONG" else device._request_queue).append(reply)
        if reply.get("reqId") == req_id:
            return reply
        logger.debug(f"Passed over the reply to request {reply.get('reqId')} of {host}, waiting for {req_id}")


class _FileChunk(NamedTuple):
    """A chunk of a file to upload: its content in base64, its length in bytes, its index, and its byte range."""

    base64: str
    original_len: int
    index: int
    bytes_from: int
    bytes_to: int


def _delay_factor(device: NETIODevice) -> float:
    """
    Returns the factor on the pauses after a request and between upload chunks: 1.0, multiplied for Wi-Fi, for each
    step of LATENCY_DELAY_STEPS the smoothed latency is over, and for HTTPS. Logs it when it changes.
    """
    factor = 1.0
    reasons: list[str] = []
    if device._on_wifi:
        factor *= WIFI_DELAY_FACTOR
        reasons.append("Wi-Fi")
    smoothed = device._latency.smoothed
    if smoothed is not None:
        for threshold, step in LATENCY_DELAY_STEPS:
            if smoothed > threshold:
                factor *= step
                reasons.append(f"latency over {threshold * 1000:.0f} ms")
    if device.use_https:
        factor *= HTTPS_DELAY_FACTOR
        reasons.append("HTTPS")
    if factor != device._delay_factor:
        device._delay_factor = factor
        logger.debug(
            f"Request delay for {device.host}: {WS_EXECUTION_DELAY * factor * 1000:.0f} ms "
            f"({', '.join(reasons) or 'base'})"
        )
    return factor


def send_request(
    device: NETIODevice,
    ws_type: str,
    ws_topic: str | None = None,
    ws_data: dict[str, Any] | None = None,
    *,
    resend: bool = True,
) -> dict[str, Any]:
    """
    Sends a request to the device's WebSocket API and returns the reply.

    Logs in first when the device object has no connection. A SUBSCRIBE reads the topic: firmware 5.4.0 and newer get
    a GET, older firmware the SUBSCRIBE and an UNSUBSCRIBE right after it, unless _raw_request() holds the topic. Every
    request is followed by a pause of WS_EXECUTION_DELAY seconds, longer on Wi-Fi, over HTTPS and at high latency. When
    the connection drops, it logs in again and sends the request again, for up to WS_RECONNECT_TIMEOUT seconds.

    Parameters
    ----------
    device : NETIODevice
        The device to send to.
    ws_type : str
        The type of the request: "HELO", "PING", "SET", "SUBSCRIBE" or "UNSUBSCRIBE". A login goes through
        device.login().
    ws_topic : str | None
        The topic of the request, None for a request without one.
    ws_data : dict[str, Any] | None
        The data of the request, None or {} for a request without any.
    resend : bool
        Whether a request that went out is sent again after the connection dropped. False for a request that may
        itself have restarted the device, which then raises CommunicationError once the device is back.

    Returns
    -------
    dict[str, Any]
        The device's reply, its data under "data". {} for a system/reset that went out before the connection
        dropped.

    Raises
    ------
    DeviceError
        The device answered with an error; UnauthorizedError, a subclass, for the code Unauthorized.
    AuthError
        The device refused a login the request needed.
    CommunicationError
        No reply came within the connection's timeout, the connection couldn't be opened or kept dropping for
        WS_RECONNECT_TIMEOUT seconds, or it dropped after a request with resend False went out.
    """
    # One request at a time on a device's connection: the keep-alive runs in a thread of its own
    with device._ws_lock:
        return _send_request(device, ws_type, ws_topic, ws_data, resend=resend, raw=False)


def _raw_request(
    device: NETIODevice,
    ws_type: str,
    ws_topic: str | None = None,
    ws_data: dict[str, Any] | None = None,
    *,
    resend: bool = True,
) -> dict[str, Any]:
    """
    Sends a request exactly as given and returns the reply, where send_request() reads: a SUBSCRIBE stays a SUBSCRIBE on
    firmware 5.4.0 and newer, and no UNSUBSCRIBE follows it. The device then sends an event with the topic's data
    whenever the topic changes, which go to the device's event queue (_wait_for_event(), _events()), until an
    UNSUBSCRIBE of the topic or the end of the connection. A topic is subscribed or not: a second SUBSCRIBE reads it,
    and one UNSUBSCRIBE ends it.

    Raises what send_request() raises.
    """
    with device._ws_lock:
        reply = _send_request(device, ws_type, ws_topic, ws_data, resend=resend, raw=True)
        if ws_topic and ws_type == "SUBSCRIBE":
            device._subscriptions.add(ws_topic)
        elif ws_topic and ws_type == "UNSUBSCRIBE":
            device._subscriptions.discard(ws_topic)
        return reply


class _Sent(NamedTuple):
    """A request that went out: the connection it went out on, the pause it needs after it, and when it was sent."""

    ws: Connection
    delay: float
    started: float


@dataclass
class _Reconnects:
    """The reconnecting of one request: when it gives up, and when its last login started. perf_counter() values."""

    deadline: float | None = None
    last_attempt: float | None = None


def _reads_with_get(device: NETIODevice) -> bool:
    """Returns whether the device's firmware reads a topic with GET. False while the version isn't known."""
    return bool(device.version) and device.version[:2] >= GET_READS_FROM


def _request(ws_type: str, request_id: int, ws_topic: str | None, ws_data: dict[str, Any] | None) -> dict[str, Any]:
    """Returns the request message, without a topic or data when there is none."""
    request: dict[str, Any] = {"type": ws_type, "reqId": request_id}
    if ws_topic:
        request["topic"] = ws_topic
    if ws_data:
        request["data"] = ws_data
    return request


def _send(device: NETIODevice, request: dict[str, Any]) -> _Sent:
    """
    Sends the request on the device's connection, logging in first when there is none.

    Raises
    ------
    ConnectionError
        The login left the device without a connection.
    """
    if device.ws is None:
        device.login(device.username, device.password)
    if device.ws is None:
        raise ConnectionError("Couldn't establish a WebSocket connection")
    # The device needs a pause after every request
    delay = WS_EXECUTION_DELAY * _delay_factor(device)
    started = perf_counter()
    device.ws.send(json.dumps(request, ensure_ascii=False))
    return _Sent(device.ws, delay, started)


def _await_reply(
    device: NETIODevice, sent: _Sent, request_id: int, ws_topic: str | None, *, unsubscribe: bool
) -> dict[str, Any]:
    """
    Keeps the pause after a request that went out and returns its reply. With unsubscribe, an UNSUBSCRIBE of the topic
    goes out in between, with its own pause. The reply's latency, without the pauses, goes to the device's record.
    """
    # The pauses aren't the device's response time
    paused = sent.delay
    sleep(sent.delay)
    device.ws_req_id += 1

    # Right after the SUBSCRIBE, so the device sends as few events as possible before the subscription ends
    if unsubscribe:
        unsubscribe_request = _request("UNSUBSCRIBE", device.ws_req_id, ws_topic, None)
        logger.debug(f"Sending request to {device.host} with payload {unsubscribe_request}")
        sent.ws.send(json.dumps(unsubscribe_request, ensure_ascii=False))
        paused += sent.delay
        sleep(sent.delay)
        device.ws_req_id += 1

    reply = _receive(sent.ws, request_id, device.host, device)
    device._latency.record(max(perf_counter() - sent.started - paused, 0.0))
    return reply


def _reconnect_after_drop(device: NETIODevice, reconnects: _Reconnects) -> None:
    """
    Logs back in after the connection dropped under a request, most likely because the device restarted or dropped
    off the network. The first drop starts WS_RECONNECT_TIMEOUT seconds, after which the connection counts as lost.

    Raises
    ------
    CommunicationError
        The connection still drops after that time, or no login succeeded within it.
    AuthError
        The device refused the login.
    """
    if reconnects.deadline is None:
        reconnects.deadline = perf_counter() + WS_RECONNECT_TIMEOUT
    elif perf_counter() >= reconnects.deadline:
        raise CommunicationError(f"Connection to {device.host} kept dropping for {WS_RECONNECT_TIMEOUT} seconds.")
    reconnects.last_attempt = _reconnect(device, reconnects.deadline, reconnects.last_attempt)


def _send_request(
    device: NETIODevice,
    ws_type: str,
    ws_topic: str | None,
    ws_data: dict[str, Any] | None,
    *,
    resend: bool,
    raw: bool,
) -> dict[str, Any]:
    """send_request() and _raw_request() once the device's connection is this thread's."""
    if device.ws is None:
        device.login(device.username, device.password)

    if ws_type == "SUBSCRIBE" and not raw and _reads_with_get(device):
        ws_type = "GET"
    request = _request(ws_type, device.ws_req_id, ws_topic, ws_data)
    request_id: int = request["reqId"]
    # A read by SUBSCRIBE ends its subscription at once, unless the topic is held: the UNSUBSCRIBE would end that too
    unsubscribe = ws_type == "SUBSCRIBE" and not raw and ws_topic not in device._subscriptions
    # How the messages below name the request
    request_name = ws_type if ws_topic is None else f"{ws_type} of {ws_topic}"
    logger.debug(f"Sending request to {device.host} with payload {request}")
    reconnects = _Reconnects()
    went_out = False
    while True:
        try:
            went_out = False
            sent = _send(device, request)
            went_out = True
            reply = _await_reply(device, sent, request_id, ws_topic, unsubscribe=unsubscribe)
            _check_reply(reply, device.host, ws_type, ws_topic)
            return reply
        except WebSocketClosedError:
            _reconnect_after_drop(device, reconnects)
            # A reset that went out ends the connection without a reply. One the drop stopped from going out, on a
            # connection that was already dead, is sent again like any other request.
            if ws_topic == RESET_TOPIC and went_out:
                return {}
            if went_out and not resend:
                raise CommunicationError(
                    f"The connection to {device.host} dropped after the {request_name} was sent, so the device "
                    "probably restarted on it. The request wasn't sent again."
                )
        except (AuthError, DeviceError):
            # A refused login, or a request the device refused, is not a communication problem
            raise
        except WebSocketTimeoutError as e:
            device._latency.record_timeout()
            raise CommunicationError(f"No reply from {device.host} to the {request_name}", str(e))
        except Exception as e:
            raise CommunicationError(f"Failed to send request to {device.host}", str(e))


def _reconnect(device: NETIODevice, deadline: float, last_attempt: float | None) -> float:
    """
    Logs back in after the connection to the device dropped. Logins start at most every WS_RECONNECT_INTERVAL
    seconds, counted from last_attempt, and failed ones are retried until the deadline passes. Both times are
    perf_counter() values.

    Returns
    -------
    float
        The start time of the successful login, to pass as last_attempt if the connection drops again.

    Raises
    ------
    CommunicationError
        No login succeeded by the deadline.
    AuthError
        The device refused the login.
    """
    while True:
        if last_attempt is not None:
            wait = min(
                last_attempt + WS_RECONNECT_INTERVAL - perf_counter(),
                deadline - perf_counter(),
            )
            if wait > 0:
                sleep(wait)
        last_attempt = perf_counter()
        try:
            device.login(device.username, device.password, logout=True)
            return last_attempt
        except CommunicationError:
            if perf_counter() >= deadline:
                raise CommunicationError(f"Couldn't reconnect to {device.host} within {WS_RECONNECT_TIMEOUT} seconds.")
            logger.debug(f"Reconnecting to {device.host} failed, retrying.")


def close_connection(ws: Connection | None, *, graceful: bool = True) -> None:
    """
    Closes a WebSocket connection to a device. The device keeps a session for every open connection and has room for
    only a few, so a connection that isn't needed any more has to be closed, not left to the garbage collector.

    Parameters
    ----------
    ws : Connection | None
        The connection to close. None does nothing.
    graceful : bool
        Send a close frame and wait for the device's reply. Otherwise the socket is shut down at once, which is meant
        for a connection that dropped or stopped answering. Default True.
    """
    if ws is None:
        return
    try:
        if graceful:
            ws.close()
        else:
            ws.shutdown()
    except Exception as e:
        # A connection that can't be closed cleanly has already dropped, the device ends its session either way
        logger.debug(f"Closing a WebSocket connection failed, dropping it: {e}")


def _gen_file_chunks(file_obj: BufferedIOBase, chunk_size: int = 2048) -> Generator[_FileChunk, None, None]:
    """Reads a binary file to its end in chunks of chunk_size bytes and yields them; an empty file yields none."""
    chunk_iterator = iter(lambda: file_obj.read(chunk_size), b"")
    current_byte = 0

    for index, chunk in enumerate(chunk_iterator, start=0):
        chunk_len = len(chunk)
        b64_string = base64.b64encode(chunk).decode("utf-8")

        bytes_from = current_byte
        bytes_to = current_byte + chunk_len  # Exclusive end

        yield _FileChunk(
            base64=b64_string,
            original_len=chunk_len,
            index=index,
            bytes_from=bytes_from,
            bytes_to=bytes_to,
        )

        current_byte += chunk_len


# What a chunk that gets no reply raises: a timeout, or a connection the device closed or reset
_NO_REPLY = (WebSocketTimeoutError, WebSocketClosedError)


def upload_file(
    device: NETIODevice, file: BufferedIOBase, upload_id: str, last_reply_timeout: float | None = None
) -> None:
    """
    Sends a file to the device through upload/chunk, in chunks of 2048 bytes with a pause between them, and keeps the
    connection to itself until the upload ends. An empty file sends nothing. Doesn't log in or reconnect: the upload
    needs the device object's connection and fails when it drops.

    Parameters
    ----------
    device : NETIODevice
        The device to upload to.
    file : BufferedIOBase
        The file, read to its end.
    upload_id : str
        The uploadId of the device's reply to the request that started the upload.
    last_reply_timeout : float | None
        For an upload the device restarts on: how long the last chunk's reply is awaited, in seconds, a missing one
        taken for the restart. The other replies, and every reply with None, are awaited UPLOAD_CHUNK_TIMEOUT seconds.

    Raises
    ------
    CommunicationError
        The device object has no connection, or the device refused or didn't answer a chunk.
    """
    # The whole upload is one use of the connection: a keep-alive between two chunks would read a chunk's reply
    with device._ws_lock:
        _upload_file(device, file, upload_id, last_reply_timeout)


def _upload_file(device: NETIODevice, file: BufferedIOBase, upload_id: str, last_reply_timeout: float | None) -> None:
    """upload_file() once the device's connection is this thread's."""
    if device.ws is None:
        raise CommunicationError("No WebSocket connection associated with the device")
    CHUNK_SIZE = 2048
    file_chunks = list(_gen_file_chunks(file, CHUNK_SIZE))
    chunks_total = len(file_chunks)
    total_size = sum(chunk.original_len for chunk in file_chunks)
    timeout = device.ws.gettimeout()
    try:
        for chunk in file_chunks:
            last = chunk.index == chunks_total - 1
            restarts = last and last_reply_timeout is not None
            device.ws.settimeout(last_reply_timeout if restarts else UPLOAD_CHUNK_TIMEOUT)
            position = f"chunk {chunk.index + 1} of {chunks_total}"
            try:
                reply = chunk_file_upload(
                    device,
                    chunk.base64,
                    chunk.bytes_from,
                    chunk.bytes_to,
                    total_size,
                    upload_id,
                    chunk.index,
                    chunks_total,
                    complete=last,
                )
            except _NO_REPLY as e:
                if isinstance(e, WebSocketTimeoutError) and not restarts:
                    device._latency.record_timeout()
                if restarts:
                    logger.debug(
                        f"Device {device.host} didn't answer the last chunk ({type(e).__name__}), taken for its restart"
                    )
                    return
                raise CommunicationError(f"Device {device.host} didn't answer {position} ({type(e).__name__})") from e
            if reply["status"] != "OK":
                raise CommunicationError(f"Device {device.host} refused {position}: {reply}")
            if not last:
                sleep(UPLOAD_CHUNK_PAUSE * _delay_factor(device))
    finally:
        device.ws.settimeout(timeout)


def chunk_file_upload(
    device: NETIODevice,
    byte_data: str,
    bytes_from: int,
    bytes_to: int,
    bytes_total: int,
    upload_id: str,
    chunk_index: int = 0,
    chunk_total: int = 1,
    *,
    complete: bool = True,
) -> dict[str, Any]:
    """
    Sends one chunk of an upload through upload/chunk and returns the device's reply. Takes no lock and makes no pause:
    upload_file() does both.

    Parameters
    ----------
    device : NETIODevice
        The device to upload to.
    byte_data : str
        The chunk in base64.
    bytes_from : int
        The chunk's first byte in the file.
    bytes_to : int
        The end of the chunk in the file, exclusive.
    bytes_total : int
        The file's size in bytes.
    upload_id : str
        The uploadId of the device's reply to the request that started the upload.
    chunk_index : int
        The chunk's index, from 0.
    chunk_total : int
        The number of chunks.
    complete : bool
        Whether this is the last chunk.

    Returns
    -------
    dict[str, Any]
        The device's reply.

    Raises
    ------
    CommunicationError
        The device object has no connection.
    WebSocketClosedError
        The connection is closed.
    WebSocketTimeoutError
        No reply came within the connection's timeout.
    """
    chunk_topic = "upload/chunk"
    ws_type = "SET"
    chunk_data = {
        "b64Data": byte_data,
        "bytesFrom": bytes_from,
        "bytesTo": bytes_to,
        "bytesTotal": bytes_total,
        "chunkIndex": chunk_index,
        "chunksTotal": chunk_total,
        "complete": complete,
        "uploadId": upload_id,
    }
    ws_request = {
        "data": chunk_data,
        "reqId": device.ws_req_id,
        "topic": chunk_topic,
        "type": ws_type,
    }

    _debug_request = {
        **ws_request,
        "data": {
            **chunk_data,
            "b64Data": f"... [{len(byte_data)} base64 characters] ...",
        },
    }
    if device.ws is None:
        raise CommunicationError("No WebSocket connection associated with the device")
    logger.debug(f"Sending request to {device.host} with payload {_debug_request}")
    req_id = ws_request["reqId"]
    started = perf_counter()
    device.ws.send(json.dumps(ws_request, ensure_ascii=False))
    device.ws_req_id += 1
    reply = _receive(device.ws, req_id, device.host, device)
    device._latency.record(perf_counter() - started)
    return reply


def generate_salt() -> str:
    """Returns a salt for an AUTH token: the SHA-256 hex digest of a random number."""
    base = random.randint(0, 2**32)
    return hashlib.sha256(str(base).encode()).hexdigest()


def generate_password_hash(username: str, password: str, public_key: str) -> str:
    """
    Returns a user's password hash, as users/create takes it and an AUTH token is built from: the SHA-256 of the
    username, the device's public key and the password, in base64.

    Parameters
    ----------
    username : str
        The user's name.
    password : str
        The user's password.
    public_key : str
        The publicKey of the device's HELO reply.

    Returns
    -------
    str
        The password hash, in base64.
    """
    salted_hash = hashlib.sha256(f"{username}{public_key}{password}".encode()).digest()
    return base64.b64encode(salted_hash).decode()


def generate_password_token(salt: str, password_hash: str) -> tuple[str, str]:
    """Returns the salt and the SHA-256 hex digest of the salt and the password hash, for generate_auth_token()."""
    pwd_hash = hashlib.sha256(f"{salt}{password_hash}".encode()).hexdigest()
    return salt, pwd_hash


def generate_auth_token(password_token: tuple[str, str], local_timestamp: int) -> str:
    """
    Returns the token of an AUTH request: the salt, a dot, and the SHA-256 hex digest of the device's time in tens of
    seconds and the password token's digest.

    Parameters
    ----------
    password_token : tuple[str, str]
        The salt and digest from generate_password_token().
    local_timestamp : int
        The localTimestamp of the device's HELO reply, its time in seconds.

    Returns
    -------
    str
        The token, the salt and the digest joined by a dot.
    """
    time_mark = str(math.floor(local_timestamp / 10))
    token_hash = hashlib.sha256(f"{time_mark}{password_token[1]}".encode()).hexdigest()
    return f"{password_token[0]}.{token_hash}"


def _check_auth_reply(reply: dict[str, Any], host: str) -> None:
    """
    Raises AuthError when the device refused the login, with the error code the device sent, such as
    InvalidCredentials or TooManyFailLogin. A reply without a status counts as a success, only firmware 5.4.0 is
    checked to send one.
    """
    status = reply.get("status")
    if status is not None and status != "OK":
        error: dict[str, Any] = reply.get("error", {})
        code = error.get("code", status)
        message = str(error.get("message", "")).rstrip(" :")
        raise AuthError(f"Login to {host} failed with {code}: {message}")


def login(device: NETIODevice, timestamp: int, public_key: str, username: str, password: str) -> dict[str, Any]:
    """
    Sends the AUTH request of a login on the device object's connection, after its HELO, and returns the device's
    reply.

    Parameters
    ----------
    device : NETIODevice
        The device to log in to.
    timestamp : int
        The localTimestamp of the HELO reply.
    public_key : str
        The publicKey of the HELO reply.
    username : str
        The user to log in as.
    password : str
        The user's password.

    Returns
    -------
    dict[str, Any]
        The device's reply.

    Raises
    ------
    CommunicationError
        The device object has no connection, or the request or its reply failed.
    AuthError
        The device refused the login, with the code it sent, such as InvalidCredentials or TooManyFailLogin.
    """
    salt = generate_salt()
    password_hash = generate_password_hash(username, password, public_key)
    password_token = generate_password_token(salt, password_hash)
    auth_token = generate_auth_token(password_token, timestamp)
    request = {
        "type": "AUTH",
        "reqId": device.ws_req_id,
        "username": username,
        "token": auth_token,
    }
    if device.ws is None:
        raise CommunicationError("No WebSocket connection associated with the device")
    try:
        device.ws.send(json.dumps(request, ensure_ascii=False))
        logger.debug(f"Sending authentication request to {device.host}, payload: {request}")
        device.ws_req_id += 1
        reply = _receive(device.ws, request["reqId"], device.host, device)
    except Exception as e:
        raise CommunicationError(f"Failed to log in to {device.host}", str(e))
    _check_auth_reply(reply, device.host)
    return reply


def device_init_login(
    ws: Connection,
    ws_req_id: int,
    timestamp: int,
    public_key: str,
    username: str,
    password: str,
    host: str,
) -> dict[str, Any]:
    """
    Sends the AUTH request of a login on a connection no device object holds yet, after its HELO, and returns the
    device's reply. Like login(), but the caller counts the request IDs.

    Parameters
    ----------
    ws : Connection
        The connection to log in on.
    ws_req_id : int
        The request's reqId.
    timestamp : int
        The localTimestamp of the HELO reply.
    public_key : str
        The publicKey of the HELO reply.
    username : str
        The user to log in as.
    password : str
        The user's password.
    host : str
        The device's host, for the log.

    Returns
    -------
    dict[str, Any]
        The device's reply.

    Raises
    ------
    AuthError
        The device refused the login, with the code it sent, such as InvalidCredentials or TooManyFailLogin.
    WebSocketClosedError
        The connection is closed.
    WebSocketTimeoutError
        No reply came within the connection's timeout.
    """
    salt = generate_salt()
    password_hash = generate_password_hash(username, password, public_key)
    password_token = generate_password_token(salt, password_hash)
    auth_token = generate_auth_token(password_token, timestamp)
    request = {
        "type": "AUTH",
        "reqId": ws_req_id,
        "username": username,
        "token": auth_token,
    }
    ws.send(json.dumps(request, ensure_ascii=False))
    logger.debug(f"Sending authentication request to {host}, payload: {request}")
    reply = _receive(ws, ws_req_id, host)
    _check_auth_reply(reply, host)
    return reply


def device_init_request(
    ws: Connection,
    ws_req_id: int,
    type: str,
    host: str,
    topic: str | None = None,
    data: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """
    Sends a request on a connection and returns the reply: the requests of initialize_esp() and, on 5.1.0 and newer,
    the HELO of every login. Unlike send_request(), it takes no lock, makes no pause, doesn't log in or reconnect, and
    sends a SUBSCRIBE as it is, never as a GET on 5.4.0 and newer. A SUBSCRIBE is followed by an UNSUBSCRIBE with reqId
    ws_req_id + 1, so the next free one is ws_req_id + 2.

    Parameters
    ----------
    ws : Connection
        The connection to send on.
    ws_req_id : int
        The request's reqId.
    type : str
        The type of the request, such as "HELO" or "SUBSCRIBE".
    host : str
        The device's host, for the log.
    topic : str | None
        The topic of the request, None for a request without one.
    data : dict[str, Any] | None
        The data of the request, None or {} for a request without any.

    Returns
    -------
    dict[str, Any]
        The device's reply.

    Raises
    ------
    DeviceError
        The device answered with an error; UnauthorizedError, a subclass, for the code Unauthorized.
    CommunicationError
        The request couldn't be sent, or no reply came within the connection's timeout.
    """
    request: dict[str, Any] = {"type": type, "reqId": ws_req_id}
    unsubscribe_needed = False
    expected_request_id = ws_req_id
    if type == "SUBSCRIBE":
        unsubscribe_needed = True
    if topic:
        request["topic"] = topic
    if data:
        request["data"] = data
    logger.debug(f"Sending request to {host} with payload {request}")
    try:
        ws.send(json.dumps(request, ensure_ascii=False))

        # A read by SUBSCRIBE leaves no subscription
        if unsubscribe_needed:
            ws_req_id += 1
            unsubscribe_request: dict[str, Any] = {
                "type": "UNSUBSCRIBE",
                "reqId": ws_req_id,
            }
            if topic:
                unsubscribe_request["topic"] = topic
            logger.debug(f"Sending request to {host} with payload {unsubscribe_request}")
            ws.send(json.dumps(unsubscribe_request, ensure_ascii=False))
        reply = _receive(ws, expected_request_id, host)
        _check_reply(reply, host, type, topic)
        return reply
    except DeviceError:
        raise
    except WebSocketTimeoutError as e:
        request_name = type if topic is None else f"{type} of {topic}"
        raise CommunicationError(f"No reply from {host} to the {request_name}", str(e))
    except Exception as e:
        raise CommunicationError(f"Failed to send request to {host}", str(e))
