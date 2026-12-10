"""Interactive mode: the menu, prompts for missing options, and no prompts when values are given."""
import builtins
import pytest

from f5auditdns import cli, interactive


def feed(monkeypatch, answers):
    it = iter(answers)
    prompts = []

    def fake_input(prompt=""):
        prompts.append(prompt)
        return next(it)
    monkeypatch.setattr(builtins, "input", fake_input)
    return prompts


def test_menu_by_number_and_name(monkeypatch, capsys):
    feed(monkeypatch, ["4"])
    assert interactive.choose_command() == "decom"
    feed(monkeypatch, ["validate"])
    assert interactive.choose_command() == "validate"
    feed(monkeypatch, ["q"])
    assert interactive.choose_command() is None
    out = capsys.readouterr().out
    assert "1  validate" in out and "5  diagram" in out and "q  quit" in out


def test_menu_rejects_unknown_then_accepts(monkeypatch, capsys):
    feed(monkeypatch, ["9", "collect"])
    assert interactive.choose_command() == "collect"
    assert "Pick a number" in capsys.readouterr().out


def test_complete_asks_only_missing_options(monkeypatch):
    prompts = feed(monkeypatch, ["raw/dir", ""])   # raw asked, output optional
    argv = interactive.complete("decom", ["decom", "-i", "ips.txt"])
    assert argv == ["decom", "-i", "ips.txt", "-r", "raw/dir"]
    assert len(prompts) == 2


def test_complete_keeps_values_given_on_command_line(monkeypatch):
    prompts = feed(monkeypatch, [])   # no prompt expected
    argv = ["decom", "-r", "raw", "--ips", "ips.txt", "-o", "out"]
    assert interactive.complete("decom", argv) == argv
    assert prompts == []


def test_required_value_is_asked_again(monkeypatch, capsys):
    feed(monkeypatch, ["", "bigip.example.com", "admin"])
    argv = interactive.complete("validate", ["validate"])
    assert argv == ["validate", "-ho", "bigip.example.com", "-u", "admin"]
    assert "This value is required." in capsys.readouterr().out


def test_help_is_not_prompted(monkeypatch):
    prompts = feed(monkeypatch, [])
    assert interactive.complete("collect", ["collect", "-h"]) == ["collect", "-h"]
    assert prompts == []


def test_diagram_mock_skips_raw(monkeypatch):
    prompts = feed(monkeypatch, ["", ""])   # IP file and output
    argv = interactive.complete("diagram", ["diagram", "--mock"])
    assert argv == ["diagram", "--mock"] and len(prompts) == 2


def test_main_without_arguments_off_terminal_still_errors(monkeypatch):
    monkeypatch.setattr(interactive, "is_interactive", lambda: False)
    with pytest.raises(SystemExit) as exc:
        cli.main([])
    assert exc.value.code == 2


def test_main_menu_quit_returns_zero(monkeypatch):
    monkeypatch.setattr(interactive, "is_interactive", lambda: True)
    feed(monkeypatch, ["q"])
    assert cli.main([]) == 0
