"""Messages of the versioned identity file (the CI channel).

Same two rules as :mod:`pwnproxy.plugins.scanners.authorization_matrix.messages_identity`:
English, and **no value** - a refusal names the identity, the field, the key and the
**name** of the variable, never a credential, a body or a marker. The literal ``No
request was sent.`` is repeated here for the same reason.
"""

from __future__ import annotations

from collections.abc import Sequence

_NO_REQUEST_SENT = "No request was sent."


def file_unreadable(path: str) -> str:
    """The import file could not be read or parsed as TOML.

    Args:
        path: File the operator named. Its contents are never quoted: a parse error
            message could echo a line of a file that must not carry secrets.

    Returns:
        The refusal, with the path and what to check.
    """
    return (
        f"The identity file at {path} cannot be read as TOML. Check that the path exists and "
        f"that the file is valid TOML: nothing was imported and nothing was written. "
        f"{_NO_REQUEST_SENT}"
    )


def file_top_key_unknown(key: str, known: Sequence[str]) -> str:
    """The file has a key that is neither ``environment`` nor a table of identities."""
    return (
        f"'{key}' is not a key of the identity file (keys: {', '.join(sorted(known))}). "
        f"Identities are declared as [[identity]], one table per identity. Nothing was "
        f"imported. {_NO_REQUEST_SENT}"
    )


def file_identities_not_an_array(key: str) -> str:
    """The ``identity`` key is not an array of tables."""
    return (
        f"'{key}' in the identity file must be an array of tables, one per identity: write "
        f"[[{key}]] before each entry. Nothing was imported. {_NO_REQUEST_SENT}"
    )


def file_environment_unknown(value: str, known: Sequence[str]) -> str:
    """The environment of the file is not one the scorer knows (it is not a secret)."""
    return (
        f"'{value}' is not an environment of pwnproxy (environments: "
        f"{', '.join(sorted(known))}). Nothing was imported. {_NO_REQUEST_SENT}"
    )


def file_label_missing(position: int) -> str:
    """An entry of the file declares no usable label."""
    return (
        f"Entry {position} of the identity file declares no label. Every entry needs a label, "
        f"the name this identity gets in findings and in the audit log. Nothing was imported. "
        f"{_NO_REQUEST_SENT}"
    )


def file_duplicate_label(label: str) -> str:
    """The same label appears twice in one file."""
    return (
        f"The identity file declares '{label}' twice. Keep one entry per label: the second one "
        f"would silently overwrite the first. Nothing was imported. {_NO_REQUEST_SENT}"
    )


def file_key_unknown(label: str, key: str, known: Sequence[str]) -> str:
    """An entry carries a key that is not a field the plugin publishes.

    Refusing by name is the point: importing the identity without the misspelled
    credential would leave a stored identity that can never authenticate.
    """
    return (
        f"'{key}' is not a field of identity '{label}' in the identity file (fields: "
        f"{', '.join(known)}). It was refused instead of importing the identity without that "
        f"value. Nothing was imported. {_NO_REQUEST_SENT}"
    )


def file_key_read_only(label: str, key: str) -> str:
    """An entry writes a field the product calculates."""
    return (
        f"The identity file sets '{key}' on identity '{label}', but the product calculates it: "
        f"an identity becomes expired when the target rejects its credential, and writing a new "
        f"cookie or authorization returns it to active. Remove the key from the file. "
        f"Nothing was imported. {_NO_REQUEST_SENT}"
    )


def file_value_not_a_string(label: str, key: str) -> str:
    """A text field of an entry came as another TOML type."""
    return (
        f"The {key} of identity '{label}' in the identity file must be quoted text. "
        f"Nothing was imported. {_NO_REQUEST_SENT}"
    )


def file_value_not_a_list(label: str, key: str) -> str:
    """A list field of an entry came as another TOML type."""
    return (
        f"The {key} of identity '{label}' in the identity file must be an array of quoted "
        f'values, for example ["app.client.test"]. Nothing was imported. {_NO_REQUEST_SENT}'
    )


def file_header_not_a_reference(label: str, key: str) -> str:
    """A credential header of the file carries a literal instead of a ``${VAR}`` reference.

    A literal in a versioned file is a secret in git, which is exactly what the format
    refuses.
    """
    example = "session=${ANA_COOKIE}" if key == "cookie" else "Bearer ${BIA_TOKEN}"
    return (
        f"The {key} of identity '{label}' in the identity file must be a variable reference, "
        f"not a value: write '{example}' and export the variable where the import runs. "
        f"Nothing was imported and the value was not shown. {_NO_REQUEST_SENT}"
    )


def file_body_without_reference(label: str) -> str:
    """A refresh body of the file carries no reference at all."""
    return (
        f"The refresh_body of identity '{label}' in the identity file must reference at least "
        f"one variable, for example 'grant_type=refresh_token&refresh_token=${{ANA_REFRESH}}'. "
        f"Nothing was imported and the body was not shown. {_NO_REQUEST_SENT}"
    )


def file_variable_missing(label: str, key: str, name: str) -> str:
    """A referenced variable is not set (or is empty) in the importing process.

    The **name** travels; the value never existed. Naming the three things is what makes
    a pipeline failure fixable without reading the plugin's source.
    """
    return (
        f"The identity file references '{name}' in the {key} of identity '{label}', but that "
        f"variable is not set (or is empty) in the environment of the process that runs the "
        f"import. Export it and run the import again. Nothing was imported. {_NO_REQUEST_SENT}"
    )


def file_api_process_environment() -> str:
    """Warning the action's result carries: whose environment resolves the references.

    Against an API that has been running for hours the variables are the ones of that
    process, not the ones of the client that called the action.
    """
    return (
        "The ${VAR} references of the file were resolved from the environment of the API "
        "process, not from the client that called the action."
    )
