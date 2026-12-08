"""
Tests of the convert command
"""

import pytest

from pathlib import Path
from typer.testing import CliRunner
from droid.__main__ import app

runner = CliRunner()

def test_check():
    """Simply test --help of droid"""
    result = runner.invoke(app, ["--help"])
    assert result.exit_code == 0

def test_convert_valid_file_default():
    """Test of valid sigma rule with default pipeline"""
    result = runner.invoke(app, ["rules", "convert", "--platform", "splunk", "--rules", "tests/files/sigma-rules/valid/convert_valid_rule.yml", "--config-file", "tests/files/test_config.toml"])
    assert result.exit_code == 0

def test_convert_invalid_file_default():
    """Test of invalid sigma rule with default pipeline"""
    result = runner.invoke(app, ["rules", "convert", "--platform", "splunk", "--rules", "tests/files/sigma-rules/invalid/convert_invalid_rule.yml", "--config-file", "tests/files/test_config.toml"])
    assert result.exit_code == 1

def test_convert_valid_file_custom():
    """Test of valid sigma rule with custom pipeline"""
    result = runner.invoke(app, ["rules", "convert", "--platform", "splunk", "--rules", "tests/files/sigma-rules/valid/convert_valid_rule.yml", "--config-file", "tests/files/test_config_custom_pipelines.toml"])
    assert result.exit_code == 0

def test_convert_valid_files_directory():
    """Test of multiple valid sigma rules with custom pipeline"""
    result = runner.invoke(app, ["rules", "convert", "--platform", "splunk", "--rules", "tests/files/sigma-rules/valid/", "--config-file", "tests/files/test_config_custom_pipelines.toml"])
    assert result.exit_code == 0

def test_convert_invalid_files_directory():
    """Test of multiple invalid sigma rules with custom pipeline"""
    result = runner.invoke(app, ["rules", "convert", "--platform", "splunk", "--rules", "tests/files/sigma-rules/invalid/", "--config-file", "tests/files/test_config_custom_pipelines.toml"])
    assert result.exit_code == 1

def test_convert_invalid_file_custom():
    """Test of invalid sigma rule with custom pipeline"""
    result = runner.invoke(app, ["rules", "convert", "--platform", "splunk", "--rules", "tests/files/sigma-rules/invalid/convert_invalid_rule.yml", "--config-file", "tests/files/test_config_custom_pipelines.toml"])
    assert result.exit_code == 1

def test_convert_valid_file_with_customer_filter():
    """Test conversion of valid sigma rule with customer-specific filter applied"""
    result = runner.invoke(app, ["rules", "convert", "--platform", "microsoft_xdr", "--rules", "tests/files/sigma-rules/valid/convert_valid_rule.yml", "--config-file", "tests/files/test_config.toml", "--mssp"])
    assert result.exit_code == 0

    # An exit code of 0 alone would also be had from a filter that never applied
    assert 'not(DeviceName startswith "DC-")' in result.stdout

def test_convert_emits_one_query_per_variant():
    """A log source served by two telemetry sources converts to two queries.

    Without the fan-out, get_pipeline_config_group breaks on the first matching
    group and the third-party EDR query is never produced at all.
    """
    result = runner.invoke(app, ["rules", "convert", "--platform", "splunk", "--rules", "tests/files/sigma-rules/valid/convert_valid_rule.yml", "--config-file", "tests/files/test_config_variants.toml"])
    assert result.exit_code == 0
    assert 'index="windows_sysmon"' in result.stdout
    assert 'index="edr_events"' in result.stdout

def test_convert_single_group_config_still_emits_one_query():
    """Configs predating variants must be untouched by the fan-out."""
    result = runner.invoke(app, ["rules", "convert", "--platform", "splunk", "--rules", "tests/files/sigma-rules/valid/convert_valid_rule.yml", "--config-file", "tests/files/test_config_custom_pipelines.toml"])
    assert result.exit_code == 0
    assert result.stdout.count('index="windows_sysmon"') == 1
    assert 'index="edr_events"' not in result.stdout

def test_file_has_correlation_detects_in_multidoc():
    """_file_has_correlation must scan every YAML document, not only the first."""
    from droid.convert import Conversion
    assert Conversion._file_has_correlation("tests/files/sigma-rules/valid/convert_valid_correlation_rule.yml") is True
    assert Conversion._file_has_correlation("tests/files/sigma-rules/valid/convert_valid_rule.yml") is False

def test_convert_correlation_rule_with_overrides():
    """Correlation rule uses format_correlation + pipelines_correlation when set.

    Without the overrides, Splunk data_model output crashes on SigmaCorrelationRule
    because finalize_query_data_model reads .logsource directly.
    """
    result = runner.invoke(app, ["rules", "convert", "--platform", "splunk", "--rules", "tests/files/sigma-rules/valid/convert_valid_correlation_rule.yml", "--config-file", "tests/files/test_config_correlation.toml"])
    assert result.exit_code == 0

def test_convert_atomic_rule_ignores_correlation_overrides():
    """Atomic rule in a config that defines correlation overrides still uses the
    regular `pipelines` + `format` (i.e. the override only fires for correlation rules)."""
    result = runner.invoke(app, ["rules", "convert", "--platform", "splunk", "--rules", "tests/files/sigma-rules/valid/convert_valid_rule.yml", "--config-file", "tests/files/test_config_correlation.toml"])
    assert result.exit_code == 0

def test_load_rule_merges_custom_from_correlation_document(tmp_path):
    """`custom` on the correlation document must surface on the loaded rule_content.

    Without the merge, downstream checks like rule_content.get("custom", {}).get("ignore_search")
    silently miss any override placed on the correlation rule (the last YAML doc),
    because load_rule used to return only the first document.
    """
    from droid.rule_loader import load_rule_content

    rule_file = tmp_path / "correlation_with_custom.yml"
    rule_file.write_text(
        "title: Atomic 1\n"
        "id: 11111111-1111-1111-1111-111111111111\n"
        "name: atomic_1\n"
        "logsource: {category: process_creation, product: windows}\n"
        "detection: {selection: {CommandLine|contains: foo.exe}, condition: selection}\n"
        "---\n"
        "title: Correlation\n"
        "id: 22222222-2222-2222-2222-222222222222\n"
        "correlation: {type: temporal, rules: [atomic_1], timespan: 10m}\n"
        "custom:\n"
        "    ignore_search: true\n"
        "    disabled: true\n"
    )

    loaded = load_rule_content(str(rule_file))

    assert loaded["title"] == "Correlation"  # correlation identity wins
    assert loaded["id"] == "22222222-2222-2222-2222-222222222222"
    assert loaded["name"] == "atomic_1"  # structural field stays from atomic
    assert loaded["logsource"] == {"category": "process_creation", "product": "windows"}
    assert loaded["custom"]["ignore_search"] is True
    assert loaded["custom"]["disabled"] is True


def test_load_rule_correlation_metadata_overrides_atomic(tmp_path):
    """Metadata fields surfaced to the target platform (title, description, level,
    date, modified, author, tags, status, references, falsepositives) must come
    from the correlation document so Sentinel/XDR/Splunk show the correlation
    rule's identity, not the first atomic rule's.
    """
    import datetime

    from droid.rule_loader import load_rule_content

    rule_file = tmp_path / "correlation_metadata.yml"
    rule_file.write_text(
        "title: Atomic 1\n"
        "id: 11111111-1111-1111-1111-111111111111\n"
        "name: atomic_1\n"
        "status: stable\n"
        "description: Atomic rule referenced by the correlation.\n"
        "author: alice\n"
        "date: 2024-01-01\n"
        "modified: 2024-06-01\n"
        "level: low\n"
        "tags: [attack.execution]\n"
        "references: [https://example.com/atomic]\n"
        "falsepositives: [Atomic noise]\n"
        "logsource: {category: process_creation, product: windows}\n"
        "detection: {selection: {CommandLine|contains: foo.exe}, condition: selection}\n"
        "---\n"
        "title: Convert Temporal Correlation Test\n"
        "id: 33333333-3333-3333-3333-333333333333\n"
        "status: test\n"
        "description: Temporal correlation over the two atomic rules above.\n"
        "author: pizza53\n"
        "date: 2026-06-02\n"
        "modified: 2026-06-10\n"
        "level: high\n"
        "tags: [attack.lateral_movement]\n"
        "references: [https://example.com/correlation]\n"
        "falsepositives: [Correlation noise]\n"
        "correlation: {type: temporal, rules: [atomic_1], timespan: 10m}\n"
    )

    loaded = load_rule_content(str(rule_file))

    assert loaded["title"] == "Convert Temporal Correlation Test"
    assert loaded["id"] == "33333333-3333-3333-3333-333333333333"
    assert loaded["status"] == "test"
    assert loaded["description"] == "Temporal correlation over the two atomic rules above."
    assert loaded["author"] == "pizza53"
    assert loaded["date"] == datetime.date(2026, 6, 2)
    assert loaded["modified"] == datetime.date(2026, 6, 10)
    assert loaded["level"] == "high"
    assert loaded["tags"] == ["attack.lateral_movement"]
    assert loaded["references"] == ["https://example.com/correlation"]
    assert loaded["falsepositives"] == ["Correlation noise"]
    # Structural fields stay from the atomic doc so pipelines + backend still work.
    assert loaded["name"] == "atomic_1"
    assert loaded["logsource"] == {"category": "process_creation", "product": "windows"}
    assert loaded["detection"] == {
        "selection": {"CommandLine|contains": "foo.exe"},
        "condition": "selection",
    }


def test_load_rule_atomic_metadata_kept_when_correlation_omits_it(tmp_path):
    """Fields the correlation document doesn't declare fall back to the atomic doc.

    Lets users keep e.g. `tags` on the atomic rule and only declare new metadata on
    the correlation rule when they want to override it.
    """
    from droid.rule_loader import load_rule_content

    rule_file = tmp_path / "partial_metadata.yml"
    rule_file.write_text(
        "title: Atomic\n"
        "id: 11111111-1111-1111-1111-111111111111\n"
        "name: atomic\n"
        "author: alice\n"
        "tags: [attack.execution]\n"
        "logsource: {category: process_creation, product: windows}\n"
        "detection: {selection: {CommandLine|contains: foo.exe}, condition: selection}\n"
        "---\n"
        "title: Correlation\n"
        "id: 22222222-2222-2222-2222-222222222222\n"
        "level: high\n"
        "correlation: {type: temporal, rules: [atomic], timespan: 10m}\n"
    )

    loaded = load_rule_content(str(rule_file))

    assert loaded["title"] == "Correlation"
    assert loaded["level"] == "high"
    # Correlation didn't declare these — atomic values flow through.
    assert loaded["author"] == "alice"
    assert loaded["tags"] == ["attack.execution"]

def test_load_rule_correlation_custom_overrides_atomic_custom(tmp_path):
    """When both atomic and correlation docs declare `custom`, the correlation wins."""
    from droid.rule_loader import load_rule_content

    rule_file = tmp_path / "both_have_custom.yml"
    rule_file.write_text(
        "title: Atomic\n"
        "id: 11111111-1111-1111-1111-111111111111\n"
        "name: atomic\n"
        "logsource: {category: process_creation, product: windows}\n"
        "detection: {selection: {CommandLine|contains: foo.exe}, condition: selection}\n"
        "custom:\n"
        "    ignore_search: false\n"
        "    earliest_time: -1h\n"
        "---\n"
        "title: Correlation\n"
        "id: 22222222-2222-2222-2222-222222222222\n"
        "correlation: {type: temporal, rules: [atomic], timespan: 10m}\n"
        "custom:\n"
        "    ignore_search: true\n"
    )

    loaded = load_rule_content(str(rule_file))

    assert loaded["custom"]["ignore_search"] is True   # correlation override wins
    assert loaded["custom"]["earliest_time"] == "-1h"  # atomic-only key preserved

def test_load_rule_single_document_unchanged(tmp_path):
    """Single-document rules behave identically to the legacy loader."""
    from droid.rule_loader import load_rule_content

    rule_file = tmp_path / "single.yml"
    rule_file.write_text(
        "title: Solo\n"
        "id: 11111111-1111-1111-1111-111111111111\n"
        "logsource: {category: process_creation, product: windows}\n"
        "detection: {selection: {CommandLine|contains: foo.exe}, condition: selection}\n"
        "custom: {ignore_search: true}\n"
    )

    loaded = load_rule_content(str(rule_file))

    assert loaded["title"] == "Solo"
    assert loaded["custom"] == {"ignore_search": True}

def test_load_rule_custom_on_atomic_only_preserved(tmp_path):
    """Multi-doc correlation file with `custom` only on the atomic doc keeps it intact."""
    from droid.rule_loader import load_rule_content

    rule_file = tmp_path / "atomic_only_custom.yml"
    rule_file.write_text(
        "title: Atomic\n"
        "id: 11111111-1111-1111-1111-111111111111\n"
        "name: atomic\n"
        "logsource: {category: process_creation, product: windows}\n"
        "detection: {selection: {CommandLine|contains: foo.exe}, condition: selection}\n"
        "custom:\n"
        "    ignore_search: true\n"
        "    disabled: true\n"
        "---\n"
        "title: Correlation\n"
        "id: 22222222-2222-2222-2222-222222222222\n"
        "correlation: {type: temporal, rules: [atomic], timespan: 10m}\n"
    )

    loaded = load_rule_content(str(rule_file))

    assert loaded["custom"] == {"ignore_search": True, "disabled": True}

def test_load_rule_multidoc_without_correlation_uses_first(tmp_path):
    """If no document is a correlation rule, no merge happens — first-doc behaviour."""
    from droid.rule_loader import load_rule_content

    rule_file = tmp_path / "two_atomic.yml"
    rule_file.write_text(
        "title: Atomic 1\n"
        "id: 11111111-1111-1111-1111-111111111111\n"
        "logsource: {category: process_creation, product: windows}\n"
        "detection: {selection: {CommandLine|contains: foo.exe}, condition: selection}\n"
        "custom: {ignore_search: true}\n"
        "---\n"
        "title: Atomic 2\n"
        "id: 22222222-2222-2222-2222-222222222222\n"
        "logsource: {category: process_creation, product: windows}\n"
        "detection: {selection: {CommandLine|contains: bar.exe}, condition: selection}\n"
        "custom: {ignore_search: false, disabled: true}\n"
    )

    loaded = load_rule_content(str(rule_file))

    # Second document is NOT a correlation rule, so its `custom` is ignored.
    assert loaded["title"] == "Atomic 1"
    assert loaded["custom"] == {"ignore_search": True}

def test_load_rule_correlation_custom_only_extra_keys_merged(tmp_path):
    """Correlation `custom` keys are added on top of atomic ones; non-overlapping keys coexist."""
    from droid.rule_loader import load_rule_content

    rule_file = tmp_path / "merge_disjoint.yml"
    rule_file.write_text(
        "title: Atomic\n"
        "id: 11111111-1111-1111-1111-111111111111\n"
        "name: atomic\n"
        "logsource: {category: process_creation, product: windows}\n"
        "detection: {selection: {CommandLine|contains: foo.exe}, condition: selection}\n"
        "custom:\n"
        "    earliest_time: -1h\n"
        "    latest_time: now\n"
        "---\n"
        "title: Correlation\n"
        "id: 22222222-2222-2222-2222-222222222222\n"
        "correlation: {type: temporal, rules: [atomic], timespan: 10m}\n"
        "custom:\n"
        "    ignore_search: true\n"
        "    removed: true\n"
    )

    loaded = load_rule_content(str(rule_file))

    assert loaded["custom"] == {
        "earliest_time": "-1h",
        "latest_time": "now",
        "ignore_search": True,
        "removed": True,
    }

def test_search_rule_short_circuits_on_correlation_ignore_search(tmp_path):
    """End-to-end: `custom.ignore_search` on the correlation doc must skip the search.

    Regression guard for the original bug — before the fix, search would still run
    against the platform because `rule_content.get("custom", {})` only ever saw the
    first atomic doc.
    """
    from droid.search import load_rule, search_rule

    rule_file = tmp_path / "corr_ignore_search.yml"
    rule_file.write_text(
        "title: Atomic\n"
        "id: 11111111-1111-1111-1111-111111111111\n"
        "name: atomic\n"
        "logsource: {category: process_creation, product: windows}\n"
        "detection: {selection: {CommandLine|contains: foo.exe}, condition: selection}\n"
        "---\n"
        "title: Correlation\n"
        "id: 22222222-2222-2222-2222-222222222222\n"
        "correlation: {type: temporal, rules: [atomic], timespan: 10m}\n"
        "custom: {ignore_search: true}\n"
    )

    rule_content = load_rule(str(rule_file))
    assert rule_content["custom"]["ignore_search"] is True

    class _Params:
        platform = "splunk"  # would otherwise try to call splunk

    # platform=None would crash inside search_rule_splunk; the early-return must fire first.
    error, search_warning = search_rule(
        _Params(), rule_content, "irrelevant-query", None, str(rule_file),
        False, False, {"json_enabled": False, "log_file": None},
    )
    assert error is False
    assert search_warning is False
def test_convert_mssp_shows_each_customer_only_their_variants():
    """MSSP convert must fan out per variant, narrowed by each customer's telemetry.

    Zoidberg carries both sources; Slurm only carries the third-party EDR and
    must never be shown (nor later sent) the native Defender query.
    """
    result = runner.invoke(app, ["--debug", "rules", "convert", "--platform", "microsoft_xdr", "--rules", "tests/files/sigma-rules/valid/convert_valid_rule.yml", "--config-file", "tests/files/test_config_variants_mssp.toml", "--mssp"])
    assert result.exit_code == 0

    # The labels are logged, the queries written to stdout, so each section runs
    # from a customer's label up to the next one.
    zoidberg = result.stdout.split("Zoidberg", 1)[1].split("Slurm", 1)[0]
    slurm = result.stdout.split("Slurm", 1)[1]

    # A failed conversion names the table in its error, so the counts below would
    # be just as happy with two errors as with two queries
    assert "Conversion failed" not in result.stdout

    # Zoidberg carries both telemetry sources, both filtered
    assert "thirdparty_edr" in zoidberg
    assert zoidberg.count("DeviceProcessEvents") == 2
    assert zoidberg.count('not(DeviceName startswith "DC-")') == 2

    # Slurm carries only the third-party EDR and must never see the native query
    assert "thirdparty_edr" in slurm
    assert slurm.count("DeviceProcessEvents") == 1

def test_convert_honours_the_platform_wide_variant_allowlist(tmp_path):
    """A deployment carrying only one of the declared sources converts only that one."""
    config = Path("tests/files/test_config_variants.toml").read_text()
    config = config.replace('[platforms.splunk]\n', '[platforms.splunk]\n\nvariants = ["edr"]\n')
    narrowed = tmp_path / "narrowed.toml"
    narrowed.write_text(config)

    result = runner.invoke(app, ["rules", "convert", "--platform", "splunk", "--rules", "tests/files/sigma-rules/valid/convert_valid_rule.yml", "--config-file", str(narrowed)])
    assert result.exit_code == 0
    assert 'index="edr_events"' in result.stdout
    assert 'index="windows_sysmon"' not in result.stdout


# A pipeline can declare that a rule cannot be expressed for a telemetry source
# by starting a failure message with "Rule not compatible". droid then warns
# instead of failing the run; any other transformation failure stays an error.
#
# These drive convert_sigma / _render_mssp_conversions directly with a recording
# logger: the CLI's console handler wraps and drops lines under CliRunner, which
# makes asserting on the log level and its structured fields unreliable.

import tomllib
from types import SimpleNamespace

MARKED_PIPELINE = "tests/files/pipelines/edr_rule_not_compatible.yml"
UNMARKED_PIPELINE = "tests/files/pipelines/edr_field_failure_unmarked.yml"
VALID_RULE = "tests/files/sigma-rules/valid/convert_valid_rule.yml"
MARKED_MESSAGE = "Rule not compatible: field not available in EDR telemetry"
LOGGER_PARAM = {"json_enabled": False, "log_file": None}


class RecordingLogger:
    """Collect every (level, message, extra) the code under test logs"""

    def __init__(self):
        self.records = []

    def _record(self, level):
        def log(message, *args, extra=None, **kwargs):
            self.records.append((level, message, extra or {}))
        return log

    def __getattr__(self, level):
        return self._record(level)

    def at(self, level):
        return [(message, extra) for lvl, message, extra in self.records if lvl == level]


def _variants_config(source, platform_name, replacements):
    """Load a variants config with some of its pipelines swapped"""
    with open(source, "rb") as f:
        config = tomllib.load(f)
    for group in config["platforms"][platform_name]["pipelines"].values():
        group["pipelines"] = [replacements.get(p, p) for p in group["pipelines"]]
    return config


def _convert_splunk(replacements):
    """Run a plain `droid rules convert` on the variants config"""
    from droid.convert import Conversion, convert_sigma, load_rule

    config = _variants_config("tests/files/test_config_variants.toml", "splunk", replacements)
    target = Conversion(config["platforms"]["splunk"], config["base"], "splunk", LOGGER_PARAM)
    parameters = SimpleNamespace(export=False, search=False, integrity=False, module=False)
    logger = RecordingLogger()

    error, _ = convert_sigma(
        parameters, logger, load_rule(VALID_RULE), VALID_RULE, target, None,
        False, False, [], LOGGER_PARAM,
    )
    return error, logger


def _convert_xdr_mssp(thirdparty_pipeline):
    """Run `droid rules convert --mssp` on the MSSP variants config"""
    from droid.convert import Conversion, _render_mssp_conversions, load_rule

    config = _variants_config(
        "tests/files/test_config_variants_mssp.toml", "microsoft_xdr",
        {"tests/files/pipelines/xdr_process_creation_thirdparty.yml": thirdparty_pipeline},
    )
    droid_config = config["platforms"]["microsoft_xdr"]
    target = Conversion(droid_config, config["base"], "microsoft_xdr", LOGGER_PARAM)
    logger = RecordingLogger()

    error = _render_mssp_conversions(
        VALID_RULE, load_rule(VALID_RULE), target, None, droid_config["export_list_mssp"], logger,
    )
    return error, logger


@pytest.mark.parametrize("message, expected", [
    (MARKED_MESSAGE, True),
    ("Rule not compatible", True),
    ("Field not available - Rule not compatible", False),
    (" Rule not compatible: leading space is not the marker", False),
    ("rule not compatible: wrong case", False),
    ("Field not available in EDR telemetry", False),
])
def test_is_rule_not_compatible(message, expected):
    from sigma.exceptions import SigmaTransformationError
    from droid.convert import is_rule_not_compatible
    assert is_rule_not_compatible(SigmaTransformationError(message)) is expected


def test_convert_rule_not_compatible_variant_warns(capsys):
    """The primary query is still emitted, the variant warns, the run passes"""
    error, logger = _convert_splunk({
        "tests/files/pipelines/splunk_process_creation_edr.yml": MARKED_PIPELINE,
    })

    assert error is False
    assert logger.at("error") == []
    assert 'index="windows_sysmon"' in capsys.readouterr().out

    [(message, extra)] = logger.at("warning")
    assert message == f"Rule not compatible: {VALID_RULE} [edr] - {MARKED_MESSAGE}"
    assert extra["rule_file"] == VALID_RULE
    assert str(extra["error"]) == MARKED_MESSAGE
    assert extra["rule_content"]["_droid_variant"]["name"] == "edr"


def test_convert_unmarked_transformation_failure_is_still_an_error():
    error, logger = _convert_splunk({
        "tests/files/pipelines/splunk_process_creation_edr.yml": UNMARKED_PIPELINE,
    })

    assert error is True
    [(message, _)] = logger.at("error")
    assert message.startswith("Sigma Transformation error")
    assert logger.at("warning") == []


def test_convert_rule_not_compatible_does_not_clear_an_earlier_error():
    """Variants share the error flag: a soft failure must not hide a real one"""
    error, logger = _convert_splunk({
        "tests/files/pipelines/splunk_process_creation.yml": UNMARKED_PIPELINE,
        "tests/files/pipelines/splunk_process_creation_edr.yml": MARKED_PIPELINE,
    })

    assert len(logger.at("error")) == 1
    assert len(logger.at("warning")) == 1
    assert error is True


def test_convert_mssp_rule_not_compatible_variant_warns(capsys):
    """DEFAULT and every customer warn for the incompatible variant, the run passes"""
    error, logger = _convert_xdr_mssp(MARKED_PIPELINE)

    assert error is False
    assert logger.at("error") == []
    warnings = logger.at("warning")
    assert len(warnings) == 3
    # pySigma appends the rule's location to its message once customer filters
    # are loaded alongside it, so only the start of the message is fixed
    for label in ("DEFAULT", "Zoidberg", "Slurm"):
        expected = f"  [{label} / thirdparty] Rule not compatible: {VALID_RULE} [thirdparty] - {MARKED_MESSAGE}"
        assert sum(message.startswith(expected) for message, _ in warnings) == 1
    for _, extra in warnings:
        assert extra["rule_file"] == VALID_RULE
        assert str(extra["error"]).startswith(MARKED_MESSAGE)

    # The native Defender query is still rendered, for DEFAULT and filtered for Zoidberg
    out = capsys.readouterr().out
    assert out.count("DeviceProcessEvents") == 2
    assert 'not(DeviceName startswith "DC-")' in out


def test_convert_mssp_unmarked_transformation_failure_is_still_an_error():
    error, logger = _convert_xdr_mssp(UNMARKED_PIPELINE)

    assert error is True
    assert any("[DEFAULT / thirdparty] Conversion failed" in m for m in (m for m, _ in logger.at("error")))
    for customer in ("Zoidberg", "Slurm"):
        assert any(f"[{customer} / thirdparty] Conversion failed" in m for m, _ in logger.at("warning"))


@pytest.mark.parametrize("mode", ["export", "integrity"])
def test_rule_not_compatible_variant_is_skipped_in_export_and_integrity(monkeypatch, mode):
    """CI runs export / integrity: the incompatible variant warns and is skipped,
    the primary is still exported / checked, and the run does not fail"""
    import droid.convert as convert_module
    from droid.convert import Conversion, convert_sigma, load_rule

    dispatched = []
    monkeypatch.setattr(convert_module, "export_rule",
                        lambda parameters, rule_content, *args: dispatched.append(rule_content) or False)
    monkeypatch.setattr(convert_module, "integrity_rule",
                        lambda parameters, rule_converted, rule_content, *args: dispatched.append(rule_content) or False)

    config = _variants_config("tests/files/test_config_variants.toml", "splunk", {
        "tests/files/pipelines/splunk_process_creation_edr.yml": MARKED_PIPELINE,
    })
    target = Conversion(config["platforms"]["splunk"], config["base"], "splunk", LOGGER_PARAM)
    parameters = SimpleNamespace(export=mode == "export", search=False, integrity=mode == "integrity", module=False)
    logger = RecordingLogger()

    error, _ = convert_sigma(
        parameters, logger, load_rule(VALID_RULE), VALID_RULE, target, None,
        False, False, [], LOGGER_PARAM,
    )

    assert error is False
    assert logger.at("error") == []
    assert [m for m, _ in logger.at("warning")] == [f"Rule not compatible: {VALID_RULE} [edr] - {MARKED_MESSAGE}"]
    assert [c["_droid_variant"]["name"] for c in dispatched] == ["sysmon"]
