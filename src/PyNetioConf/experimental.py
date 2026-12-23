"""
Marking of methods for a feature whose firmware isn't released yet. Such a method may change or go with the release.
"""

import functools
import inspect
import threading
import warnings
from collections.abc import Callable
from types import FrameType
from typing import ParamSpec, TypeVar

from .groups import GROUPED

P = ParamSpec("P")
R = TypeVar("R")

# A frame's module name says whether it runs PyNetioConf's code; its file name can't, as an import through a relative
# path keeps the path's ".."
_PACKAGE_NAME = "PyNetioConf"
_GROUPS_MODULE = "PyNetioConf.groups"
# The stacklevel of the method's caller for a warning from _warn(), on an interpreter that doesn't give frames
_CALLER_STACKLEVEL = 3

_warned: set[str] = set()
_warned_lock = threading.Lock()


class ExperimentalWarning(UserWarning):
    """An experimental method was called: its firmware isn't released yet, and the method may change or go."""


def experimental(feature: str, firmware: str) -> Callable[[Callable[P, R]], Callable[P, R]]:
    """
    Marks a method as experimental: its first call in a process warns with ExperimentalWarning. A call from another of
    PyNetioConf's methods neither warns nor counts as the first.

    Parameters
    ----------
    feature : str
        The feature the method belongs to, such as "output groups".
    firmware : str
        The firmware version the feature came with, such as "5.4.0".

    Returns
    -------
    Callable[[Callable[P, R]], Callable[P, R]]
        The decorator.
    """

    def decorate(method: Callable[P, R]) -> Callable[P, R]:
        @functools.wraps(method)
        def wrapper(*args: P.args, **kwargs: P.kwargs) -> R:
            if not _called_by_package() and _first_call(method.__qualname__):
                _warn(method.__name__, feature, firmware)
            return method(*args, **kwargs)

        return wrapper

    return decorate


def _called_by_package() -> bool:
    """
    Whether the method the decorator's wrapper runs was called by another of PyNetioConf's methods. A call through a
    group is the caller's own.
    """
    # This function's frame: its caller is the wrapper, and the wrapper's caller the method's
    frame = inspect.currentframe()
    wrapper_frame = None if frame is None else frame.f_back
    method_caller = None if wrapper_frame is None else wrapper_frame.f_back
    try:
        if method_caller is None:
            return False
        return _in_package(method_caller) and _module_name(method_caller) != _GROUPS_MODULE
    finally:
        # A function's own frame in one of its locals is a reference cycle
        del frame, wrapper_frame, method_caller


def _first_call(qualified_name: str) -> bool:
    """Whether this is the method's first call in the process; records the call."""
    with _warned_lock:
        if qualified_name in _warned:
            return False
        _warned.add(qualified_name)
        return True


def _warn(method_name: str, feature: str, firmware: str) -> None:
    """
    Warns that a method is experimental, called from the decorator's wrapper. The warning points at the first line
    outside PyNetioConf on the way to the call, and names the method by its group when the call came through one.
    """
    # This function's frame: its caller is the wrapper, and the wrapper's caller the method's
    frame = inspect.currentframe()
    wrapper_frame = None if frame is None else frame.f_back
    method_caller = None if wrapper_frame is None else wrapper_frame.f_back
    try:
        warnings.warn(
            f"{_called_name(method_name, method_caller)}() is experimental: {feature} came with firmware {firmware}, "
            "which isn't released yet, so the method may change or go",
            ExperimentalWarning,
            stacklevel=_stacklevel_outside_package(frame),
        )
    finally:
        # A function's own frame in one of its locals is a reference cycle
        del frame, wrapper_frame, method_caller


def _called_name(method_name: str, caller: FrameType | None) -> str:
    """The method's name as its caller called it: by its group, such as outputs.groups.get_all, from groups.py."""
    called_through_group = caller is not None and _module_name(caller) == _GROUPS_MODULE
    if called_through_group and method_name in GROUPED:
        return GROUPED[method_name]
    return method_name


def _stacklevel_outside_package(frame: FrameType | None) -> int:
    """
    The stacklevel of a warnings.warn() in frame that points at the first frame outside PyNetioConf: the line that
    called into the library, through a group or another of its methods as well.
    """
    if frame is None:
        return _CALLER_STACKLEVEL
    stacklevel = 1
    while _in_package(frame):
        outer = frame.f_back
        if outer is None:
            break
        frame = outer
        stacklevel += 1
    return stacklevel


def _in_package(frame: FrameType) -> bool:
    """Whether the frame runs code of PyNetioConf."""
    module_name = _module_name(frame)
    return module_name == _PACKAGE_NAME or module_name.startswith(f"{_PACKAGE_NAME}.")


def _module_name(frame: FrameType) -> str:
    """The name of the module whose code the frame runs, empty for code run without one."""
    return str(frame.f_globals.get("__name__", ""))
