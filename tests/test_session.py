"""Rich menu regression tests; no network or real BIG-IP required."""
import builtins
from pathlib import Path
from rich.console import Console
from f5auditdns import session


def setup_session(monkeypatch, answers):
    it = iter(answers)
    monkeypatch.setattr(builtins, "input", lambda prompt="": next(it))
    return session.Session(console=Console(width=100, color_system=None))


def test_session_stays_open_until_q(monkeypatch):
    ui = setup_session(monkeypatch, ["1", "", "2", "0", "q"])
    calls = []
    monkeypatch.setattr(ui, "validate", lambda: calls.append("validate") or session.Result())
    monkeypatch.setattr(ui, "collect", lambda: calls.append("collect") or session.Result())
    assert ui.run() == 0
    assert calls == ["validate", "collect"]


def test_error_returns_to_menu(monkeypatch):
    ui = setup_session(monkeypatch, ["1", "2", "q"])
    calls = []
    def bad():
        raise ValueError("test error")
    monkeypatch.setattr(ui, "validate", bad)
    monkeypatch.setattr(ui, "collect", lambda: calls.append("collect") or session.Result())
    assert ui.run() == 0
    assert calls == ["collect"]


def test_collect_next_action_reuses_snapshot(monkeypatch):
    ui = setup_session(monkeypatch, ["1", "", "", ""])
    ui.raw = Path("raw")
    result = session.Result(folder=ui.raw, raw=ui.raw)
    assert ui.next_action("collect", result) == "analyze"
    assert ui.offline_inputs("analyze")[0] == Path("raw")


def test_quit_from_next_action(monkeypatch):
    ui = setup_session(monkeypatch, ["1", "Q"])
    monkeypatch.setattr(ui, "validate", lambda: session.Result())
    assert ui.run() == 0
