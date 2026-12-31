"""Closed JSON-Schema validator for external MCP tool arguments (design D12).

The schema comes from a third-party server, not from pydantic, so it is data
and must be validated as such: only a bounded subset is understood (``type``,
``properties``, ``required``, ``additionalProperties``, ``items``, ``enum``,
``const``, ``minLength``/``maxLength``, ``minimum``/``maximum``, ``anyOf``,
``oneOf``, ``allOf``, ``not``). Anything outside the subset is ignored (it
cannot make the schema stricter, so ignoring it only relaxes; the scope and
secret scan of the arguments still runs separately) and ``$ref`` is refused
outright — it would let a schema point at an arbitrary local file.

Validation returns a readable list of errors, never raising on a malformed
schema (a server serving garbage schemas gets its tool listed but every call
refused with a clear message). No ``jsonschema`` dependency: the project does
not declare one and the subset above is small and testable.
"""

from __future__ import annotations

from typing import Any

#: Types a JSON Schema ``type`` may name.
_JSON_TYPES = frozenset({"object", "array", "string", "number", "integer", "boolean", "null"})

#: Keys refused in a schema: a ``$ref`` could read a local file (``file://``).
_FORBIDDEN_KEYS = frozenset({"$ref"})


class SchemaError(ValueError):
    """The schema itself is unusable (not an object, or carries a ``$ref``)."""


def _type_matches(value: Any, name: str) -> bool:
    if name == "object":
        return isinstance(value, dict)
    if name == "array":
        return isinstance(value, list)
    if name == "string":
        return isinstance(value, str)
    if name == "boolean":
        return isinstance(value, bool)
    if name == "null":
        return value is None
    if name == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if name == "number":
        return isinstance(value, int | float) and not isinstance(value, bool)
    return False


def validate_schema_shape(schema: Any) -> dict[str, Any]:
    """Refuse a schema that is not an object or that carries a ``$ref``."""
    if not isinstance(schema, dict):
        raise SchemaError("tool schema must be a JSON object")
    _check_no_ref(schema, depth=0)
    return schema


def _check_no_ref(node: Any, depth: int) -> None:
    if depth > 64:
        raise SchemaError("tool schema is nested too deeply")
    if isinstance(node, dict):
        for key, value in node.items():
            if key in _FORBIDDEN_KEYS:
                raise SchemaError("tool schema carries $ref, not supported")
            _check_no_ref(value, depth + 1)
    elif isinstance(node, list):
        for child in node:
            _check_no_ref(child, depth + 1)


def validate_value(value: Any, schema: Any, *, path: str = "$", depth: int = 0) -> list[str]:
    """Validate *value* against *schema*; return human-readable errors.

    An empty list means the value conforms to the understood subset.
    """
    errors: list[str] = []
    if depth > 64:
        return [f"{path}: value nested too deeply to validate"]
    if not isinstance(schema, dict):
        return []
    if any(key in schema for key in _FORBIDDEN_KEYS):
        return [f"{path}: schema carries $ref, not supported"]

    schema_type = schema.get("type")
    if isinstance(schema_type, str):
        if schema_type in _JSON_TYPES and not _type_matches(value, schema_type):
            errors.append(f"{path}: expected {schema_type}")
            return errors
    elif isinstance(schema_type, list):
        allowed = [t for t in schema_type if isinstance(t, str) and t in _JSON_TYPES]
        if allowed and not any(_type_matches(value, t) for t in allowed):
            errors.append(f"{path}: expected one of {', '.join(allowed)}")
            return errors

    if "const" in schema and value != schema["const"]:
        errors.append(f"{path}: must equal the fixed value")
    enum = schema.get("enum")
    if isinstance(enum, list) and value not in enum:
        errors.append(f"{path}: value not in the allowed set")

    for combinator, mode in (("allOf", "all"), ("anyOf", "any"), ("oneOf", "one")):
        options = schema.get(combinator)
        if not isinstance(options, list) or not options:
            continue
        results = [validate_value(value, option, path=path, depth=depth + 1) for option in options]
        passed = sum(1 for result in results if not result)
        if mode == "all":
            for result in results:
                errors.extend(result)
        elif mode == "any" and passed == 0:
            errors.append(f"{path}: matches none of the allowed schemas")
        elif mode == "one" and passed != 1:
            errors.append(f"{path}: must match exactly one allowed schema")

    not_schema = schema.get("not")
    if isinstance(not_schema, dict) and not validate_value(value, not_schema, path=path, depth=depth + 1):
        errors.append(f"{path}: matches a forbidden schema")

    if isinstance(value, str):
        errors.extend(_check_string(value, schema, path))
    elif isinstance(value, int | float) and not isinstance(value, bool):
        errors.extend(_check_number(value, schema, path))
    elif isinstance(value, dict):
        errors.extend(_check_object(value, schema, path, depth))
    elif isinstance(value, list):
        errors.extend(_check_array(value, schema, path, depth))
    return errors


def _check_string(value: str, schema: dict[str, Any], path: str) -> list[str]:
    errors: list[str] = []
    min_length = schema.get("minLength")
    if isinstance(min_length, int) and len(value) < min_length:
        errors.append(f"{path}: shorter than {min_length} characters")
    max_length = schema.get("maxLength")
    if isinstance(max_length, int) and len(value) > max_length:
        errors.append(f"{path}: longer than {max_length} characters")
    return errors


def _check_number(value: int | float, schema: dict[str, Any], path: str) -> list[str]:
    errors: list[str] = []
    minimum = schema.get("minimum")
    if isinstance(minimum, int | float) and value < minimum:
        errors.append(f"{path}: below the minimum")
    maximum = schema.get("maximum")
    if isinstance(maximum, int | float) and value > maximum:
        errors.append(f"{path}: above the maximum")
    return errors


def _check_object(value: dict[str, Any], schema: dict[str, Any], path: str, depth: int) -> list[str]:
    errors: list[str] = []
    required = schema.get("required")
    if isinstance(required, list):
        for name in required:
            if isinstance(name, str) and name not in value:
                errors.append(f"{path}: missing required field {name!r}")
    properties = schema.get("properties")
    properties = properties if isinstance(properties, dict) else {}
    for name, child in value.items():
        if name in properties:
            errors.extend(
                validate_value(child, properties[name], path=f"{path}.{name}", depth=depth + 1)
            )
        else:
            additional = schema.get("additionalProperties", True)
            if additional is False:
                errors.append(f"{path}: unexpected field {name!r}")
            elif isinstance(additional, dict):
                errors.extend(
                    validate_value(child, additional, path=f"{path}.{name}", depth=depth + 1)
                )
    return errors


def _check_array(value: list[Any], schema: dict[str, Any], path: str, depth: int) -> list[str]:
    errors: list[str] = []
    items = schema.get("items")
    if isinstance(items, dict):
        for index, child in enumerate(value):
            errors.extend(validate_value(child, items, path=f"{path}[{index}]", depth=depth + 1))
    min_items = schema.get("minItems")
    if isinstance(min_items, int) and len(value) < min_items:
        errors.append(f"{path}: has fewer than {min_items} items")
    max_items = schema.get("maxItems")
    if isinstance(max_items, int) and len(value) > max_items:
        errors.append(f"{path}: has more than {max_items} items")
    return errors


def validate_arguments(arguments: Any, schema: dict[str, Any]) -> tuple[bool, list[str]]:
    """Validate tool *arguments* against *schema*.

    Returns:
        ``(ok, errors)``; ``ok`` is true only when there are no errors. A
        malformed schema yields ``(False, [message])`` — the call is refused
        with a clear message rather than trusting the arguments.
    """
    try:
        checked = validate_schema_shape(schema)
    except SchemaError as exc:
        return False, [str(exc)]
    if not isinstance(arguments, dict):
        return False, ["arguments must be a JSON object"]
    errors = validate_value(arguments, checked)
    return (not errors, errors)


__all__ = [
    "SchemaError",
    "validate_arguments",
    "validate_schema_shape",
    "validate_value",
]
