import gzip
import shutil
from pathlib import Path

from typer.testing import CliRunner

from patchfirst.cli import app
from patchfirst.feeds import cache

FIXTURES = Path(__file__).parent / "fixtures"
runner = CliRunner()


def test_env_var_overrides_the_cache_dir(tmp_path, monkeypatch):
    monkeypatch.setenv("PATCHFIRST_CACHE_DIR", str(tmp_path / "mine"))
    assert cache.default_cache_dir() == tmp_path / "mine"


def test_without_the_env_var_the_os_cache_dir_is_used(monkeypatch):
    monkeypatch.delenv("PATCHFIRST_CACHE_DIR", raising=False)
    assert cache.default_cache_dir().name.lower() == "patchfirst" or (
        cache.default_cache_dir().parent.name.lower() == "patchfirst"
    )


def test_blank_env_var_is_ignored(monkeypatch):
    monkeypatch.setenv("PATCHFIRST_CACHE_DIR", "   ")
    monkeypatch.delenv("XDG_CACHE_HOME", raising=False)
    assert cache.default_cache_dir() != Path("   ")
    assert "patchfirst" in str(cache.default_cache_dir()).lower()


def test_tilde_is_expanded(monkeypatch):
    monkeypatch.setenv("PATCHFIRST_CACHE_DIR", "~/pf-cache")
    assert "~" not in str(cache.default_cache_dir())
    assert cache.default_cache_dir().name == "pf-cache"


def test_feeds_are_written_to_and_read_from_the_override(tmp_path, monkeypatch):
    target = tmp_path / "custom"
    monkeypatch.setenv("PATCHFIRST_CACHE_DIR", str(target))
    kev = (FIXTURES / "kev_sample.json").read_bytes()
    epss = gzip.compress((FIXTURES / "epss_sample.csv").read_bytes())
    monkeypatch.setattr(
        cache, "download", lambda url, *, client=None: kev if "cisa.gov" in url else epss
    )
    update = runner.invoke(app, ["update"])
    assert update.exit_code == 0, update.output
    assert (target / "kev.json").exists() and (target / "epss.csv.gz").exists()

    info = runner.invoke(app, ["info"], env={"COLUMNS": "200"})
    assert str(target) in info.stdout.replace("\n", "")
    assert "fresh" in info.stdout


def test_offline_reads_the_override_cache(tmp_path, monkeypatch):
    target = tmp_path / "custom"
    target.mkdir()
    shutil.copy(FIXTURES / "kev_sample.json", target / "kev.json")
    (target / "epss.csv.gz").write_bytes(gzip.compress((FIXTURES / "epss_sample.csv").read_bytes()))
    monkeypatch.setenv("PATCHFIRST_CACHE_DIR", str(target))
    result = runner.invoke(
        app, ["analyze", str(FIXTURES / "sample.nessus"), "--offline", "-f", "csv"]
    )
    assert result.exit_code == 0, result.output
    assert result.stdout.startswith("rank,")
