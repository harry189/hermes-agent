"""Local-only hook wiring Jarvis's level4_guard (R-007) and verify_result
(security-review.md §2.2 Regel 6) into computer_use dispatch.

This is a deliberate, documented pin deviation on top of the B-5 patch
(commit 0eddfed0d, branch security/b5-opt-in-screenshot-persistence) --
see docs/hermes/version-verification.md in the Jarvis repository
(G:\\AI\\Dev\\JarvisWorkspace\\Jarvis). Unlike B-5, this is NOT upstream-fit:
it encodes Jarvis-specific security policy and imports Jarvis-repo-local
Python modules via sys.path, not a general hermes-agent bugfix. Local
override only, no upstream PR.

Design context: https://github.com/harry189/Jarvis/issues/6 (comments),
issues #58 and #60.

Fails closed throughout: if the Jarvis modules can't be imported, or the
sticky-target pid is unknown, every input action is blocked -- never
silently skipped.
"""

from __future__ import annotations

import logging
import os
import sys
from typing import Any, Optional

logger = logging.getLogger(__name__)

_DEFAULT_JARVIS_REPO = r"G:\AI\Dev\JarvisWorkspace\Jarvis"

_ACTION_MAP = {
    "click": "click",
    "double_click": "click",
    "right_click": "click",
    "middle_click": "click",
    "drag": "click",
    "scroll": "click",
    "type": "type_text",
    "key": "hotkey",
    "set_value": "set_value",
}


class Level4HookUnavailable(RuntimeError):
    """level4_guard/verify_result could not be imported. Callers must
    fail closed on this -- never treat it as "no guard configured"."""


class Level4Blocked(RuntimeError):
    """The Level-4 guard denied this action."""


_guard_module = None
_verify_module = None


def _jarvis_module_path() -> str:
    root = os.environ.get("HERMES_JARVIS_REPO", _DEFAULT_JARVIS_REPO)
    return os.path.join(root, "mcp-servers", "windows-desktop-control")


def _load_modules():
    global _guard_module, _verify_module
    if _guard_module is not None and _verify_module is not None:
        return _guard_module, _verify_module
    path = _jarvis_module_path()
    if path not in sys.path:
        sys.path.insert(0, path)
    try:
        import level4_guard  # type: ignore
        import verify_result  # type: ignore
    except Exception as e:
        raise Level4HookUnavailable(
            f"could not import level4_guard/verify_result from {path!r}: {e}"
        ) from e
    _guard_module = level4_guard
    _verify_module = verify_result
    return _guard_module, _verify_module


def _resolve_process_path(pid: int) -> Optional[str]:
    try:
        import psutil
        return psutil.Process(pid).exe()
    except Exception as e:
        logger.debug("could not resolve exe path for pid=%s: %s", pid, e)
        return None


def check_input_action(action: str, pid: Optional[int]) -> None:
    """Raise Level4Blocked if `action` against the process at `pid` is
    denied. Raises Level4HookUnavailable (also to be treated as a deny
    by the caller) if the guard modules can't be loaded.

    `pid` is expected to be the backend's current sticky-target pid
    (e.g. CuaDriverBackend._active_pid). None (no capture/focus_app has
    run yet this session) is treated as unresolvable and denied --
    same fail-closed rule level4_guard itself uses for an unresolvable
    elevation lookup.
    """
    guard, _ = _load_modules()
    mapped = _ACTION_MAP.get(action)
    if mapped is None:
        raise Level4Blocked(f"no Level-4 mapping for action {action!r}; denying")
    if pid is None:
        raise Level4Blocked("no sticky target pid known; denying (fail-closed)")
    process_path = _resolve_process_path(pid)
    target = guard.WindowTarget(pid=pid, process_path=process_path)
    decision = guard.check_action(guard.ActionType(mapped), target)
    if not decision.allowed:
        raise Level4Blocked(f"{decision.rule}: {decision.reason}")


def driver_verdict_status(res: Any) -> dict:
    """Evaluate cua-driver's own verdict on an ActionResult via
    verify_result.DriverVerdict and return a small JSON-safe dict to
    attach to the tool response -- never silently dropped.

    Never raises: if the Jarvis modules are unavailable, returns an
    explicit "unconfirmed" record saying so, rather than blocking the
    already-executed action's response (the pre-flight check in
    check_input_action() is where blocking belongs; this only shapes
    how success is reported after the fact, per Regel 6).
    """
    try:
        _, verify_result_mod = _load_modules()
    except Level4HookUnavailable as e:
        return {"status": "unconfirmed", "detail": f"verification module unavailable: {e}"}
    verdict = verify_result_mod.DriverVerdict(
        verified=getattr(res, "verified", None),
        effect=getattr(res, "effect", None),
    )
    result = verify_result_mod.verify(
        verdict, verify_result_mod.StateSnapshot(), verify_result_mod.StateSnapshot()
    )
    return {"status": result.status.value, "detail": result.detail}
