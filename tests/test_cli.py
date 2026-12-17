import shutil

from quiet_inbox.cli import build_parser, main


def test_parser_commands():
    p = build_parser()
    for cmd in ("check", "auth", "triage", "learn", "digest", "serve"):
        assert p.parse_args([cmd]).command == cmd


def test_check_with_example_files(tmp_path, capsys):
    from conftest import ROOT
    shutil.copy(ROOT / "config.example.yaml", tmp_path / "config.yaml")
    shutil.copy(ROOT / "rules.example.yaml", tmp_path / "rules.yaml")
    assert main(["--config", str(tmp_path / "config.yaml"), "check"]) == 0
    assert "auto_archive=False" in capsys.readouterr().out


def test_missing_config_is_clean_error(tmp_path, capsys):
    assert main(["--config", str(tmp_path / "nope.yaml"), "check"]) == 2
