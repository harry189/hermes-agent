"""Tests for the local-only Level-4/Regel-6 hook (Jarvis issues #58, #60).

Not upstream -- see tools/computer_use/level4_hook.py and
docs/hermes/version-verification.md in the Jarvis repository.
"""

from __future__ import annotations

import json
import os
from unittest.mock import patch

import pytest


@pytest.fixture(autouse=True)
def _reset_backend():
    from tools.computer_use.tool import reset_backend_for_tests
    reset_backend_for_tests()
    with patch.dict(os.environ, {"HERMES_COMPUTER_USE_BACKEND": "noop"}, clear=False):
        yield
    reset_backend_for_tests()


@pytest.fixture
def noop_backend():
    from tools.computer_use.tool import _get_backend
    return _get_backend()


@pytest.fixture
def fake_elevation(monkeypatch):
    """Override level4_guard.checker.check_action's elevation_check default.

    check_action's elevation_check is a keyword-only default
    (`elevation_check=is_process_elevated`), bound once at import time --
    patching the underlying win32_integrity function afterwards does not
    affect an already-bound default. check_action's own docstring says
    this parameter exists specifically so tests don't depend on real
    Win32 processes; since level4_hook.check_input_action doesn't expose
    it to its own callers, override the bound default directly for the
    duration of the test.
    """
    def _set(elevated: bool):
        from tools.computer_use.level4_hook import _load_modules
        _load_modules()  # ensures the Jarvis repo path is on sys.path first
        import level4_guard.checker as checker_mod
        monkeypatch.setitem(
            checker_mod.check_action.__kwdefaults__, "elevation_check", lambda pid: elevated
        )
    return _set


class TestCheckInputAction:
    def test_allows_non_elevated_non_admin_target(self, fake_elevation):
        from tools.computer_use.level4_hook import check_input_action

        fake_elevation(False)
        with patch(
            "tools.computer_use.level4_hook._resolve_process_path",
            return_value=r"C:\Windows\System32\notepad.exe",
        ):
            check_input_action("click", 1234)  # must not raise

    def test_blocks_known_admin_surface_regardless_of_elevation(self, fake_elevation):
        from tools.computer_use.level4_hook import Level4Blocked, check_input_action

        fake_elevation(False)
        with patch(
            "tools.computer_use.level4_hook._resolve_process_path",
            return_value=r"C:\Windows\System32\consent.exe",
        ):
            with pytest.raises(Level4Blocked):
                check_input_action("click", 1)

    def test_blocks_elevated_process(self, fake_elevation):
        from tools.computer_use.level4_hook import Level4Blocked, check_input_action

        fake_elevation(True)
        with patch(
            "tools.computer_use.level4_hook._resolve_process_path",
            return_value=r"C:\Windows\System32\notepad.exe",
        ):
            with pytest.raises(Level4Blocked):
                check_input_action("click", 1234)

    def test_blocks_when_pid_unknown(self):
        from tools.computer_use.level4_hook import Level4Blocked, check_input_action

        with pytest.raises(Level4Blocked):
            check_input_action("click", None)

    def test_blocks_unmapped_action(self, fake_elevation):
        from tools.computer_use.level4_hook import Level4Blocked, check_input_action

        fake_elevation(False)
        with patch(
            "tools.computer_use.level4_hook._resolve_process_path",
            return_value=r"C:\Windows\System32\notepad.exe",
        ):
            with pytest.raises(Level4Blocked):
                check_input_action("wait", 1234)


class _FakeRealBackend:
    """Stands in for the real CuaDriverBackend for hook-gating tests.

    The Level-4 gate is allowlisted to isinstance(backend, CuaDriverBackend)
    -- see handle_computer_use -- specifically so the many lightweight
    backend doubles scattered across this test suite (_NoopBackend,
    per-test _RecordingBackend classes, ...) are never accidentally
    gated. To exercise the gate itself, the fake_real_backend fixture
    below also monkeypatches CuaDriverBackend to point at this class, so
    isinstance() sees it as "the real thing" for the duration of the
    test. Delegates everything else to a real _NoopBackend by composition.
    """

    def __init__(self):
        from tools.computer_use.tool import _NoopBackend
        self._inner = _NoopBackend()
        self._active_pid = None

    def __getattr__(self, name):
        return getattr(self._inner, name)


@pytest.fixture
def fake_real_backend(monkeypatch):
    backend = _FakeRealBackend()
    monkeypatch.setattr("tools.computer_use.tool._get_backend", lambda **kw: backend)
    monkeypatch.setattr("tools.computer_use.cua_backend.CuaDriverBackend", _FakeRealBackend)
    return backend


class TestHandleComputerUseIntegration:
    """End-to-end through handle_computer_use, same entry point the model
    calls -- not just the hook module in isolation."""

    def test_click_blocked_without_prior_capture_or_focus(self, fake_real_backend):
        # No _active_pid set, so this exercises the fail-closed "no
        # sticky target pid known" path through the real dispatch entry
        # point.
        from tools.computer_use.tool import handle_computer_use

        result = handle_computer_use({"action": "click", "coordinate": [10, 10]})
        payload = json.loads(result)
        assert payload["code"] == "level4_blocked"
        assert payload["ok"] is False
        assert fake_real_backend.calls == []  # never reached the backend

    def test_click_allowed_when_target_resolves_safe(self, fake_real_backend, fake_elevation):
        from tools.computer_use.tool import handle_computer_use

        fake_real_backend._active_pid = 4242
        fake_elevation(False)
        with patch(
            "tools.computer_use.level4_hook._resolve_process_path",
            return_value=r"C:\Windows\System32\notepad.exe",
        ):
            result = handle_computer_use({"action": "click", "coordinate": [10, 10]})
        payload = json.loads(result)
        assert payload.get("code") != "level4_blocked"
        assert fake_real_backend.calls  # reached the backend this time

    def test_click_blocked_against_elevated_target(self, fake_real_backend, fake_elevation):
        from tools.computer_use.tool import handle_computer_use

        fake_real_backend._active_pid = 4242
        fake_elevation(True)
        with patch(
            "tools.computer_use.level4_hook._resolve_process_path",
            return_value=r"C:\Windows\System32\notepad.exe",
        ):
            result = handle_computer_use({"action": "click", "coordinate": [10, 10]})
        payload = json.loads(result)
        assert payload["code"] == "level4_blocked"
        assert fake_real_backend.calls == []

    def test_action_payload_carries_level4_verification_marker(
        self, fake_real_backend, fake_elevation
    ):
        from tools.computer_use.tool import handle_computer_use

        fake_real_backend._active_pid = 4242
        fake_elevation(False)
        with patch(
            "tools.computer_use.level4_hook._resolve_process_path",
            return_value=r"C:\Windows\System32\notepad.exe",
        ):
            result = handle_computer_use({"action": "click", "coordinate": [10, 10]})
        payload = json.loads(result)
        # The fake backend's ActionResult carries no verified/effect
        # fields, so this must surface as explicitly unconfirmed, never
        # silently absent.
        assert payload["level4_verification"]["status"] == "unconfirmed"

    def test_non_input_action_is_not_gated(self, fake_real_backend):
        # list_windows is read-only / already manifest-allow-listed;
        # the hook must not touch it at all.
        from tools.computer_use.tool import handle_computer_use

        result = handle_computer_use({"action": "list_windows"})
        payload = json.loads(result)
        assert "code" not in payload or payload.get("code") != "level4_blocked"

    def test_noop_backend_is_exempt_from_the_gate(self, noop_backend):
        # The CI/test double performs no real host interaction, so
        # gating it would only break unrelated pre-existing test
        # coverage without protecting anything real.
        from tools.computer_use.tool import handle_computer_use

        result = handle_computer_use({"action": "click", "coordinate": [10, 10]})
        payload = json.loads(result)
        assert payload.get("code") != "level4_blocked"
        assert noop_backend.calls


class TestDriverVerdictStatus:
    def test_confirmed_when_driver_agrees(self):
        from tools.computer_use.backend import ActionResult
        from tools.computer_use.level4_hook import driver_verdict_status

        res = ActionResult(ok=True, action="type", verified=True, effect="confirmed")
        status = driver_verdict_status(res)
        assert status["status"] == "confirmed"

    def test_contradicted_on_suspected_noop(self):
        from tools.computer_use.backend import ActionResult
        from tools.computer_use.level4_hook import driver_verdict_status

        res = ActionResult(ok=True, action="click", verified=False, effect="suspected_noop")
        status = driver_verdict_status(res)
        assert status["status"] == "contradicted"

    def test_unconfirmed_when_fields_absent(self):
        from tools.computer_use.backend import ActionResult
        from tools.computer_use.level4_hook import driver_verdict_status

        res = ActionResult(ok=True, action="click")
        status = driver_verdict_status(res)
        assert status["status"] == "unconfirmed"
