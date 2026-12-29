"""Pure value helpers of the ghost-field probe: dotted-key read/write, benign values.

Expected values come from the module's own contract (docstrings), not from running
the code: a dotted key walks an exact nested path, a plain key is found recursively,
a scalar blocking a dotted path refuses the write, and each ``inferred_value_type``
has its own benign-value rule.
"""

from __future__ import annotations

from pwnproxy.plugins.scanners.authorization_matrix.stateful_values import (
    ARRAY_CANARY,
    CANARY_PREFIX,
    MISSING,
    benign_value,
    find_key,
    inject_key,
)


class TestFindKey:
    def test_a_dotted_key_walks_the_exact_nested_path(self):
        assert find_key({"data": {"urlId": "abc"}}, "data.urlId") == "abc"

    def test_a_dotted_key_missing_at_the_leaf_is_missing(self):
        assert find_key({"data": {}}, "data.urlId") is MISSING

    def test_a_dotted_key_missing_at_the_first_step_is_missing(self):
        assert find_key({"other": 1}, "data.urlId") is MISSING

    def test_a_dotted_key_refuses_a_non_dict_intermediate(self):
        assert find_key({"data": "not-a-dict"}, "data.urlId") is MISSING

    def test_a_plain_key_is_found_at_the_top_level(self):
        assert find_key({"isPro": True}, "isPro") is True

    def test_a_plain_key_is_searched_recursively_through_nested_dicts(self):
        assert find_key({"outer": {"isPro": True}}, "isPro") is True

    def test_a_plain_key_is_searched_through_a_list_of_dicts(self):
        assert find_key({"items": [{"a": 1}, {"isPro": True}]}, "isPro") is True

    def test_a_plain_key_absent_everywhere_is_missing(self):
        assert find_key({"a": {"b": 1}}, "isPro") is MISSING


class TestInjectKey:
    def test_sets_a_plain_key_without_mutating_the_original(self):
        original = {"a": 1}

        result = inject_key(original, "a", 2)

        assert result == {"a": 2}
        assert original == {"a": 1}

    def test_a_dotted_key_creates_missing_intermediate_objects(self):
        assert inject_key({}, "data.urlId", "x") == {"data": {"urlId": "x"}}

    def test_a_dotted_key_overwrites_an_existing_leaf(self):
        result = inject_key({"data": {"urlId": "old"}}, "data.urlId", "new")

        assert result == {"data": {"urlId": "new"}}

    def test_a_scalar_in_the_dotted_path_refuses_the_write(self):
        assert inject_key({"data": "scalar"}, "data.urlId", "x") is None

    def test_deep_clones_nested_structures(self):
        original = {"data": {"nested": {"x": 1}}}

        result = inject_key(original, "other", "value")
        result["data"]["nested"]["x"] = 999

        assert original["data"]["nested"]["x"] == 1


class TestBenignValue:
    def test_boolean_injects_true_when_observed_was_not_true(self):
        assert benign_value("boolean", False) is True
        assert benign_value("boolean", MISSING) is True

    def test_boolean_is_skipped_when_already_true(self):
        assert benign_value("boolean", True) is MISSING

    def test_string_gets_the_canary_prefix(self):
        value = benign_value("string", "anything")

        assert value.startswith(CANARY_PREFIX)
        assert len(value) == len(CANARY_PREFIX) + 4

    def test_number_starts_at_one_when_absent_or_null(self):
        assert benign_value("number", MISSING) == 1
        assert benign_value("number", None) == 1

    def test_number_increments_an_observed_int(self):
        assert benign_value("number", 5) == 6

    def test_number_increments_an_observed_float(self):
        assert benign_value("number", 5.5) == 6.5

    def test_number_skips_a_boolean_value(self):
        # bool is an int subclass in Python: must be excluded explicitly.
        assert benign_value("number", True) is MISSING

    def test_array_gets_the_canary_when_absent_null_or_empty(self):
        assert benign_value("array", MISSING) == ARRAY_CANARY
        assert benign_value("array", None) == ARRAY_CANARY
        assert benign_value("array", []) == ARRAY_CANARY

    def test_array_is_skipped_when_it_already_carries_elements(self):
        assert benign_value("array", [1]) is MISSING

    def test_object_and_unknown_types_are_always_skipped(self):
        assert benign_value("object", {}) is MISSING
        assert benign_value("unknown-type", "x") is MISSING
