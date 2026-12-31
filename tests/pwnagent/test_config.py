"""Contract tests for :mod:`pwnproxy.services.pwnagent.config` (D4, D15, D16).

One rule per test: invalid values (text, boolean, zero, negative, NaN,
infinite, out-of-range ``max_parallel_tasks``, non-string ``redis_url``)
fall back to that key's default with an ERROR log naming the key, while
valid sibling keys are respected. A broken TOML file falls back entirely,
with an error. A missing file/section is the plain defaults with NO error.
"""

from __future__ import annotations

import logging

import pytest

from pwnproxy.services.pwnagent.config import PwnAgentConfig, load_pwnagent_config

CONFIG_LOGGER = "pwnproxy.services.pwnagent.config"


def _write(tmp_path, text: str) -> None:
    (tmp_path / "config.toml").write_text(text, encoding="utf-8")


def _errors(caplog) -> list[str]:
    return [r.getMessage() for r in caplog.records if r.levelno == logging.ERROR]


class TestDefaults:
    def test_missing_file_yields_defaults_without_errors(self, tmp_path, caplog):
        with caplog.at_level(logging.ERROR, logger=CONFIG_LOGGER):
            config = load_pwnagent_config(tmp_path)
        assert config == PwnAgentConfig()
        assert _errors(caplog) == []

    def test_file_without_pwnagent_section_yields_defaults(self, tmp_path, caplog):
        _write(tmp_path, "[triage]\nenabled = false\n")
        with caplog.at_level(logging.ERROR, logger=CONFIG_LOGGER):
            config = load_pwnagent_config(tmp_path)
        assert config == PwnAgentConfig()
        assert _errors(caplog) == []

    def test_empty_section_yields_defaults(self, tmp_path, caplog):
        _write(tmp_path, "[pwnagent]\n")
        with caplog.at_level(logging.ERROR, logger=CONFIG_LOGGER):
            config = load_pwnagent_config(tmp_path)
        assert config == PwnAgentConfig()
        assert _errors(caplog) == []


class TestValidValues:
    def test_every_key_is_respected(self, tmp_path, caplog):
        _write(
            tmp_path,
            "[pwnagent]\n"
            "max_steps = 30\n"
            "max_cost_per_task_usd = 0.25\n"
            "max_cost_per_turn_usd = 1.5\n"
            "max_cost_per_run_usd = 25.0\n"
            "max_turns_without_human = 7\n"
            "turn_timeout_s = 120.0\n"
            "max_parallel_tasks = 2\n"
            'redis_url = "redis://127.0.0.1:6379/0"\n',
        )
        with caplog.at_level(logging.ERROR, logger=CONFIG_LOGGER):
            config = load_pwnagent_config(tmp_path)
        assert config == PwnAgentConfig(
            max_steps=30,
            max_cost_per_task_usd=0.25,
            max_cost_per_turn_usd=1.5,
            max_cost_per_run_usd=25.0,
            max_turns_without_human=7,
            turn_timeout_s=120.0,
            max_parallel_tasks=2,
            redis_url="redis://127.0.0.1:6379/0",
        )
        assert _errors(caplog) == []

    def test_an_empty_redis_url_is_a_valid_value(self, tmp_path, caplog):
        _write(tmp_path, '[pwnagent]\nredis_url = ""\n')
        with caplog.at_level(logging.ERROR, logger=CONFIG_LOGGER):
            config = load_pwnagent_config(tmp_path)
        assert config.redis_url == ""
        assert _errors(caplog) == []

    def test_an_int_is_accepted_for_a_float_key(self, tmp_path):
        _write(tmp_path, "[pwnagent]\nmax_cost_per_run_usd = 9\n")
        config = load_pwnagent_config(tmp_path)
        assert (config.max_cost_per_run_usd, config.max_steps) == (9.0, 20)


class TestInvalidValues:
    @pytest.mark.parametrize(
        ("toml_line", "key"),
        [
            ('max_steps = "twelve"', "max_steps"),  # text for an int key
            ("max_steps = true", "max_steps"),  # boolean (int subclass!)
            ("max_steps = 0", "max_steps"),  # zero
            ("max_steps = -3", "max_steps"),  # negative
            ("max_steps = 12.5", "max_steps"),  # float for an int key
            ("max_steps = 12.0", "max_steps"),  # integral float still invalid
            ('max_cost_per_turn_usd = "cheap"', "max_cost_per_turn_usd"),
            ("max_cost_per_turn_usd = true", "max_cost_per_turn_usd"),
            ("max_cost_per_turn_usd = 0", "max_cost_per_turn_usd"),
            ("max_cost_per_turn_usd = 0.0", "max_cost_per_turn_usd"),
            ("max_cost_per_turn_usd = -0.5", "max_cost_per_turn_usd"),
            ("max_cost_per_turn_usd = nan", "max_cost_per_turn_usd"),
            ("max_cost_per_turn_usd = inf", "max_cost_per_turn_usd"),
            ("max_cost_per_turn_usd = -inf", "max_cost_per_turn_usd"),
            ("turn_timeout_s = nan", "turn_timeout_s"),
            ("max_turns_without_human = 0", "max_turns_without_human"),
            ("max_cost_per_task_usd = [1, 2]", "max_cost_per_task_usd"),  # table/array
            ("redis_url = 42", "redis_url"),  # number for the one string key (D16)
            ("redis_url = true", "redis_url"),  # boolean for the string key
        ],
    )
    def test_invalid_value_falls_back_to_the_default_and_logs_the_key(
        self, tmp_path, caplog, toml_line, key
    ):
        _write(tmp_path, f"[pwnagent]\n{toml_line}\nmax_cost_per_run_usd = 9.5\n")
        with caplog.at_level(logging.ERROR, logger=CONFIG_LOGGER):
            config = load_pwnagent_config(tmp_path)
        defaults = PwnAgentConfig()
        assert getattr(config, key) == getattr(defaults, key)
        # The valid sibling key is respected -- one bad key poisons nothing else.
        assert config.max_cost_per_run_usd == 9.5
        errors = _errors(caplog)
        assert len(errors) == 1
        assert key in errors[0]

    @pytest.mark.parametrize(("raw", "expected"), [(1, 1), (2, 2), (3, 3)])
    def test_max_parallel_tasks_inside_the_range(self, tmp_path, raw, expected):
        _write(tmp_path, f"[pwnagent]\nmax_parallel_tasks = {raw}\n")
        assert load_pwnagent_config(tmp_path).max_parallel_tasks == expected

    @pytest.mark.parametrize("raw", [0, -1, 4, 99])
    def test_max_parallel_tasks_outside_the_range_falls_back(self, tmp_path, caplog, raw):
        _write(tmp_path, f"[pwnagent]\nmax_parallel_tasks = {raw}\n")
        with caplog.at_level(logging.ERROR, logger=CONFIG_LOGGER):
            config = load_pwnagent_config(tmp_path)
        assert config.max_parallel_tasks == PwnAgentConfig().max_parallel_tasks
        assert "max_parallel_tasks" in _errors(caplog)[0]


class TestBrokenFile:
    def test_unparseable_toml_yields_all_defaults_and_one_error(self, tmp_path, caplog):
        _write(tmp_path, "[pwnagent\nmax_steps = \n")
        with caplog.at_level(logging.ERROR, logger=CONFIG_LOGGER):
            config = load_pwnagent_config(tmp_path)
        assert config == PwnAgentConfig()
        assert len(_errors(caplog)) == 1

    def test_non_table_section_yields_all_defaults_and_one_error(self, tmp_path, caplog):
        _write(tmp_path, "pwnagent = 5\n")
        with caplog.at_level(logging.ERROR, logger=CONFIG_LOGGER):
            config = load_pwnagent_config(tmp_path)
        assert config == PwnAgentConfig()
        errors = _errors(caplog)
        assert len(errors) == 1
        assert "pwnagent" in errors[0]
