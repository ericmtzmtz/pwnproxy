"""The embedded weak-secret list and the signature reproduction.

Zero requests live here: given a captured ``HS*`` token, every entry of
:data:`WEAK_SECRETS` re-signs the captured ``header.payload`` and the result is
compared with the captured signature **byte for byte** (constant time,
:func:`hmac.compare_digest`). An exact reproduction IS the verdict - the finding
goes out with ``confidence="confirmed"`` because the server's own signature came
back out of our hands - and the evidence names the entry by its **position**
(``entry N of M``), never the secret: the list travels inside the package, so the
operator can identify the entry offline and nothing leaks on the wire or in the
report.

The list is written for this package (obvious placeholders, documentation examples
and the most common weak keys an engineer ships by accident); no third-party list
is copied in, in whole or in part.
"""

from __future__ import annotations

import hmac

from pwnproxy.plugins.scanners.jwt.forge import HMAC_HASHES, sign_hmac
from pwnproxy.plugins.scanners.jwt.tokens import DecodedToken

#: Obvious secrets, written for this package. Order matters: the evidence names an
#: entry by its 1-based position in it.
WEAK_SECRETS: tuple[str, ...] = (
    # Documentation placeholders and templates (the jwt.io family and friends).
    "secret",
    "s3cr3t",
    "thesecret",
    "my-secret",
    "my-secret-key",
    "mysecretkey",
    "my_secret_key",
    "your-secret-key",
    "your-secret-key-here",
    "your-256-bit-secret",
    "your-384-bit-secret",
    "your-512-bit-secret",
    "your-signing-key",
    "your-jwt-secret",
    "changeme",
    "change_me",
    "ChangeMe",
    "changeit",
    "replace-me",
    "replaceme",
    "placeholder",
    "dummy",
    "example",
    "example-secret",
    "example-key",
    "sample",
    "insert-your-key-here",
    "insert_your_key_here",
    # Empty-ish and filler values.
    "test",
    "testing",
    "temp",
    "temporary",
    "xxxxxx",
    "todo",
    "fixme",
    "tbd",
    "none",
    "None",
    "null",
    "nil",
    "void",
    "blank",
    "empty",
    "default",
    "foo",
    "bar",
    "baz",
    # Generic key names found in tutorials and configs.
    "key",
    "the-key",
    "app-key",
    "signing-key",
    "secretkey",
    "secret-key",
    "shared-secret",
    "private",
    "public",
    "insecure",
    "debug",
    "development",
    "dev",
    "staging",
    "production",
    "demo",
    "acme",
    "company",
    "corp",
    "hackme",
    "pwn",
    "pwnproxy",
    "jwt",
    "jwt-secret",
    "jwt_secret",
    "hs256-secret",
    "hmac-secret",
    "token-secret",
    "auth-secret",
    "session-secret",
    "cookie-secret",
    "api-secret",
    "secret123",
    "notsosecret",
    "topsecret",
    "classified",
    "confidential",
    "keep-it-private",
    "dont-tell-anyone",
    "donttellanyone",
    "shhh",
    # The most common weak passwords and keystrokes (engineer accidents).
    "password",
    "Password",
    "password1",
    "Password1",
    "passw0rd",
    "Passw0rd",
    "p@ssw0rd",
    "letmein",
    "Letmein",
    "opensesame",
    "welcome",
    "Welcome",
    "welcome1",
    "Welcome1",
    "WELCOME1",
    "welcome123",
    "admin",
    "Admin",
    "admin123",
    "Admin123",
    "admin1234",
    "administrator",
    "root",
    "Root",
    "root123",
    "toor",
    "superuser",
    "user",
    "user123",
    "guest",
    "guest123",
    "login",
    "oracle",
    "system",
    "manager",
    "staff",
    "qwerty",
    "QWERTY",
    "qwertyuiop",
    "qwerty123",
    "qwerty1",
    "123456",
    "1234567",
    "12345678",
    "123456789",
    "1234567890",
    "12345678910",
    "12345",
    "1234",
    "111111",
    "000000",
    "121212",
    "112233",
    "123123",
    "654321",
    "7654321",
    "987654321",
    "1q2w3e4r",
    "1q2w3e4r5t",
    "1qaz2wsx",
    "qazwsx",
    "qazwsxedc",
    "zaq12wsx",
    "!qaz2wsx",
    "abc123",
    "ABC123",
    "abcd1234",
    "a1b2c3d4",
    "aaaa",
    "asd123",
    "asdfgh",
    "asdfghjkl",
    "zxcvbn",
    "zxcvbnm",
    "hunter2",
    "Hunter2",
    "iloveyou",
    "Iloveyou",
    "loveme",
    "please",
    "starwars",
    "starwars1",
    "matrix",
    "trinity",
    "pokemon",
    "pikachu",
    "dragon",
    "sunshine",
    "sunshine1",
    "princess",
    "ninja",
    "superman",
    "Superman",
    "superman1",
    "batman",
    "Batman",
    "batman1",
    "ironman",
    "spiderman",
    "spiderman1",
    "transformers",
    "master",
    "master123",
    "whatever",
    "hello",
    "Hello123",
    "hey",
    "hola",
    # Seasonal and casing variants of the above (the typos people ship).
    "spring2024",
    "summer2024",
    "winter2024",
    "autumn2024",
    "january",
    "monday",
    "friday",
    "ChangeMe!",
    "Abcd1234!",
    "Test1234",
    "Testing123",
    "Qwerty123!",
    "Welcome123",
    "Passw0rd1",
    # Phrases from tutorials and blog posts about JWT signing.
    "thisisasecret",
    "this-is-a-secret",
    "this is a secret",
    "notasecret",
    "ChangeItNow",
    "myprecious",
    "my_precious",
    "my-precious",
    "keyboard-cat",
    "keyboard cat",
    "do not use this",
    "donotusethis",
    "in production use a real secret",
    "use-a-real-secret",
    "real-secret-goes-here",
    "replace_this_value",
    "your-app-secret-here",
)


def match_signature(decoded: DecodedToken) -> int | None:
    """Return the 1-based position of the entry that reproduces the signature.

    Only ``HS*`` algorithms are tried: an ``RS*`` or ``none`` token never walks the
    list. The comparison is byte-exact and constant time, so the returned position
    means *this very signature*, not a near neighbour.

    Args:
        decoded: The captured token, already validated by :mod:`...tokens`.

    Returns:
        The position (``1``-based) of the matching entry, or ``None`` when no
        entry reproduces the captured signature.
    """
    if decoded.alg not in HMAC_HASHES:
        return None
    signature = decoded.signature
    if not signature:
        return None
    for position, secret in enumerate(WEAK_SECRETS, start=1):
        candidate = sign_hmac(decoded.signing_input, secret.encode("utf-8"), decoded.alg)
        if hmac.compare_digest(candidate, signature):
            return position
    return None
