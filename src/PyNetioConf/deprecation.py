"""
Keeps a call that passes a flag by position working until PyNetioConf 1.0. The flags of the public methods are
keyword-only; a call written before that still works and gets a DeprecationWarning.
"""

import functools
import inspect
import warnings
from collections.abc import Callable
from types import FrameType
from typing import Any, ParamSpec, TypeVar, cast

P = ParamSpec("P")
R = TypeVar("R")

# A frame's module name says whether it runs PyNetioConf's code
_PACKAGE_NAME = "PyNetioConf"
# The version in which a flag passed by position stops working
REMOVED_IN = "1.0"


def positional_deprecated(
    *names: str, flag_first: bool = False, called: str | None = None
) -> Callable[[Callable[P, R]], Callable[P, R]]:
    """
    Lets a method whose arguments names are keyword-only still take them by position, in this order after its
    positional arguments, with a DeprecationWarning that points at the caller's line.

    Parameters
    ----------
    *names : str
        The keyword-only arguments that used to be positional, in their old order.
    flag_first : bool
        The one name used to be the first argument, before the positional ones: a call with one positional argument
        more than the method takes now, or with a bool in first place and the flag not given by keyword, is one in
        the old order.
    called : str | None
        The method's name in the warning. None takes the method's own; a group's method gives its grouped name, such
        as "rules.set".

    Returns
    -------
    Callable[[Callable[P, R]], Callable[P, R]]
        The decorator.
    """

    def decorate(method: Callable[P, R]) -> Callable[P, R]:
        parameters = inspect.signature(method).parameters.values()
        positional_count = sum(1 for parameter in parameters if parameter.kind is parameter.POSITIONAL_OR_KEYWORD)
        shown = method.__name__ if called is None else called

        @functools.wraps(method)
        def wrapper(*args: Any, **kwargs: Any) -> R:
            if flag_first:
                moved, kept = _leading_flag(args, positional_count, names[0], given=names[0] in kwargs)
            else:
                moved, kept = _trailing_arguments(args, positional_count, names, shown)
            if not moved:
                return method(*args, **kwargs)
            for name in moved:
                if name in kwargs:
                    raise TypeError(f"{shown}() got multiple values for argument '{name}'")
            _warn(shown, list(moved))
            return method(*kept, **kwargs, **moved)

        return cast(Callable[P, R], wrapper)

    return decorate


def _leading_flag(
    args: tuple[Any, ...], positional_count: int, name: str, *, given: bool
) -> tuple[dict[str, Any], tuple[Any, ...]]:
    """
    The flag a call in the old order passed first, after self, by its name, and the arguments without it. A call is
    in the old order when it has one positional argument more than the method takes now, or a bool in first place
    while the flag isn't given by keyword.
    """
    passed = args[1:]
    one_more = len(args) == positional_count + 1
    bool_first = bool(passed) and isinstance(passed[0], bool) and not given
    if not (one_more or bool_first):
        return {}, args
    return {name: passed[0]}, args[:1] + passed[1:]


def _trailing_arguments(
    args: tuple[Any, ...], positional_count: int, names: tuple[str, ...], shown: str
) -> tuple[dict[str, Any], tuple[Any, ...]]:
    """The arguments a call passed by position beyond the method's positional ones, by their names, and the rest."""
    extra = args[positional_count:]
    if len(extra) > len(names):
        # self isn't one of the caller's arguments
        most = positional_count - 1 + len(names)
        raise TypeError(f"{shown}() takes at most {most} positional arguments ({len(args) - 1} given)")
    return dict(zip(names, extra)), args[:positional_count]


def _warn(shown: str, moved: list[str]) -> None:
    """Warns that the arguments moved were passed by position, at the first line outside PyNetioConf."""
    one = len(moved) == 1
    listed = moved[0] if one else f"{', '.join(moved[:-1])} and {moved[-1]}"
    frame = inspect.currentframe()
    try:
        warnings.warn(
            f"Passing {listed} to {shown}() by position is deprecated and stops working in PyNetioConf {REMOVED_IN}, "
            f"pass {'it' if one else 'them'} by keyword",
            DeprecationWarning,
            stacklevel=_stacklevel_outside_package(frame),
        )
    finally:
        # A function's own frame in one of its locals is a reference cycle
        del frame


def _stacklevel_outside_package(frame: FrameType | None) -> int:
    """The stacklevel of a warnings.warn() in frame that points at the first frame outside PyNetioConf."""
    stacklevel = 1
    while frame is not None and _in_package(frame):
        frame = frame.f_back
        stacklevel += 1
    return stacklevel


def _in_package(frame: FrameType) -> bool:
    """Whether the frame runs code of PyNetioConf."""
    module_name = str(frame.f_globals["__name__"]) if "__name__" in frame.f_globals else ""
    return module_name == _PACKAGE_NAME or module_name.startswith(f"{_PACKAGE_NAME}.")
