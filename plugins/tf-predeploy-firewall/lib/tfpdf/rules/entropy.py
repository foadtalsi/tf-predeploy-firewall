"""Detect high-entropy strings that do not match known credential formats."""

from __future__ import annotations

import math
import re

#: The shortest literal worth measuring. Below this, even a genuinely random
#: string's entropy estimate is too noisy to accuse anyone over.
ENTROPY_MIN_LENGTH = 24

#: Bits per character. Notable calibration points: English prose sits around 3,
#: hex maxes out at 4 (16 symbols), UUIDs land ~3.6 because of their fixed
#: dashes, and random base64 runs ~5.2. The threshold sits above every
#: identifier format cloud providers emit and below what actual random tokens
#: produce.
ENTROPY_THRESHOLD = 4.4

#: Shapes that can carry high entropy while being public by design. Cloud
#: identifiers, URLs and paths are the usual suspects; interpolations never
#: reach this code because they aren't literals.
BENIGN_PREFIXES = (
    "arn:",
    "ami-",
    "subnet-",
    "sg-",
    "vpc-",
    "vol-",
    "snap-",
    "eni-",
    "eip-",
    "i-",
    "rtb-",
    "igw-",
    "nat-",
    "acl-",
    "dopt-",
    "pcx-",
    "tgw-",
    "fs-",
    "http://",
    "https://",
    "s3://",
    "ssh-rsa ",
    "ssh-ed25519 ",
    "/",
    "./",
    "../",
    # Google resource names: projects/my-project/locations/europe-west1/keyRings/...
    "projects/",
    "organizations/",
    "folders/",
    "locations/",
    # Azure resource IDs and the GUID-heavy strings around them.
    "/subscriptions/",
    "urn:",
)

_WHITESPACE = (" ", "\t", "\n")


#: Words that mark a value as a stand-in for a secret wherever they appear. They are looked for in
#: the value lowercased with everything but letters and digits removed, so "change_me" and
#: "not-a-real" match.
#:
#: A weak password written in full (password123, secret, default-password) is on neither list: it
#: is a real credential in source, however poor.
PLACEHOLDER_WORDS = (
    "placeholder",
    "changeme",
    "changeit",
    "replaceme",
    "notareal",
    "redacted",
    "managedin",
    "xxxx",
)

#: Ordinary words that mark a stand-in only when they stand alone ("your-api-key-here", "REPLACE
#: ME"), or when the value has no digit among its letters ("yourpassword"). People also build real
#: passwords from them: "yourS3cretPassw0rd".
ORDINARY_PLACEHOLDER_WORDS = (
    "dummy",
    "example",
    "replace",
    "your",
    "insert",
    "todo",
    "fake",
    "sample",
    "mock",
)

#: The ending of the keys the AWS documentation uses.
_DOCUMENTATION_KEY_ENDINGS = ("EXAMPLE", "EXAMPLEKEY")

#: "PLEASE ENTER CLIENT SECRET", "PASTE TOKEN FROM THE PORTAL": a sentence that says what to do.
_INSTRUCTION_RE = re.compile(r"(?:please\s+(?:enter|provide)|paste)\s+\S", re.IGNORECASE)

_WORD_RE = re.compile(r"[a-z0-9]+")
_DIGIT_BEFORE_A_LETTER_RE = re.compile(r"[0-9].*[a-z]", re.DOTALL)

#: Characters a masked value is made of: "********", "••••••••".
_MASK_CHARACTERS = frozenset("*•")


def looks_like_placeholder(value: str) -> bool:
    """Recognize a value written to be replaced: REPLACE ME, <YOUR_API_KEY>, changeme, xxxxxxxx,
    ********, sk-placeholder-..., the AWS documentation keys (AKIAIOSFODNN7EXAMPLE)."""
    stripped = value.strip()
    if not stripped:
        return False
    # <YOUR_API_KEY>, <redacted>: a name in angle brackets is a slot to fill in.
    if stripped.startswith("<") and stripped.endswith(">"):
        return True
    if set(stripped) <= _MASK_CHARACTERS or _INSTRUCTION_RE.match(stripped):
        return True
    letters_and_digits = "".join(character for character in stripped.lower() if character.isalnum())
    if any(word in letters_and_digits for word in PLACEHOLDER_WORDS):
        return True
    if stripped.endswith(_DOCUMENTATION_KEY_ENDINGS):
        return True
    if not set(ORDINARY_PLACEHOLDER_WORDS).isdisjoint(_WORD_RE.findall(stripped.lower())):
        return True
    return not _DIGIT_BEFORE_A_LETTER_RE.search(letters_and_digits) and any(
        word in letters_and_digits for word in ORDINARY_PLACEHOLDER_WORDS
    )


def is_public_by_shape(value: str) -> bool:
    """Recognize values that are public by structure, regardless of entropy."""
    return value.lower().startswith(BENIGN_PREFIXES)


#: An SSH public key, and a certificate, a certificate request or a public key in PEM form.
_PUBLIC_KEY_MATERIAL_RE = re.compile(
    r"\b(?:ssh-(?:rsa|dss|ed25519)|ecdsa-sha2-\S+)\s+[A-Za-z0-9+/=]+"
    r"|-----BEGIN (?P<kind>[A-Z ]*(?:CERTIFICATE|CERTIFICATE REQUEST|PUBLIC KEY))-----"
    r".*?-----END (?P=kind)-----",
    re.DOTALL,
)


def without_public_key_material(value: str) -> str:
    """The value without the public keys and certificates written in it, which look as random as
    a secret. What surrounds them, such as the rest of a startup script, is kept."""
    return _PUBLIC_KEY_MATERIAL_RE.sub("", value)


def shannon_entropy(s: str) -> float:
    """Return Shannon entropy in bits per character."""
    if not s:
        return 0.0
    data = s.encode("utf-8")
    freq = [0] * 256
    for b in data:
        freq[b] += 1
    total = float(len(data))
    h = 0.0
    for n in freq:
        if n == 0:
            continue
        p = n / total
        h -= p * math.log2(p)
    return h


def looks_like_secret(value: str) -> tuple[float, bool]:
    """Check whether a literal resembles a generated secret and return its measured entropy."""
    if byte_len(value) < ENTROPY_MIN_LENGTH:
        return 0.0, False
    # Whitespace excludes prose only from entropy checks. Known credentials embedded in scripts
    # must still be detected.
    if any(c in value for c in _WHITESPACE):
        return 0.0, False
    if is_public_by_shape(value):
        return 0.0, False

    h = shannon_entropy(value)
    if h < ENTROPY_THRESHOLD:
        return 0.0, False
    return h, True


#: Values a setting takes, not a secret, under a name that looks like one. Cognito's
#: `token_validity_units { access_token = "minutes" }` is the case that put it here: the name
#: says token, the value is a unit of time.
SETTING_WORDS = frozenset(
    {
        "seconds",
        "minutes",
        "hours",
        "days",
        "weeks",
        "months",
        "years",
        "enabled",
        "disabled",
        "enable",
        "disable",
        "none",
        "null",
        "undefined",
        "notset",
        "auto",
        "automatic",
        "manual",
        "required",
        "optional",
        "preferred",
        "on",
        "off",
        "yes",
        "no",
        "allow",
        "deny",
        "read",
        "write",
        "default",
        "managed",
        "custom",
        "random",
        "generated",
    }
)

#: Prefixes of a reference to a secret kept elsewhere: the way the value is supposed to be
#: written, so reporting it would punish the fix.
SECRET_REFERENCE_PREFIXES = (
    # An ARN names something in AWS, whatever the service, and is never a credential itself.
    "arn:aws",
    # A template filled when the program starts: {{resolve:ssm:...}}, {{ .db_password }},
    # ${DB_PASSWORD}, and Grafana's $__env{DB_PASSWORD}.
    "{{",
    "${",
    "$__",
    "@microsoft.keyvault(",
    "vault:",
    "bao:",
    "ssm:",
    "secretsmanager:",
    "sm://",
    "gcp-secret://",
    "op://",
)


#: `Server=db;Database=orders;User ID=app` and `jdbc:postgresql://db/orders`.
_CONNECTION_STRING_RE = re.compile(r"(?:[^=;]+=[^;]*;)+(?:[^=;]+=[^;]*)?|jdbc:.*", re.DOTALL)

#: The parts of a connection string that hold a credential: `Password=...`, `AccountKey=...`,
#: `user:password@host` and Oracle's `user/password@host`.
_CONNECTION_CREDENTIAL_RE = re.compile(
    r"(?:pass|pwd|key|secret|token|sig|credential)[\w ]*=\s*[^\s;&]|[^/:@;]+[:/][^/:@]+@",
    re.IGNORECASE,
)


def _is_connection_string_without_credential(value: str) -> bool:
    return (
        _CONNECTION_STRING_RE.fullmatch(value) is not None
        and _CONNECTION_CREDENTIAL_RE.search(value) is None
    )


#: `desktops.example.com`, which is what connection_string holds on a WorkSpaces alias.
_DOMAIN_NAME_RE = re.compile(r"(?:[a-z0-9-]+\.){2,}[a-z]{2,}")


#: `HF_TOKEN`: the name of the environment variable that holds the credential.
_CREDENTIAL_VARIABLE_NAME_RE = re.compile(r"[A-Z]+_(?:[A-Z]+_)*(?:KEY|PASSWORD|SECRET|TOKEN)")


#: `my-client-secret`, `billing-api-key`: words that say which secret goes there.
_NAME_OF_A_SECRET_RE = re.compile(
    r"(?:[a-z]+[-_])*(?:client|api|access|auth|private|oauth)[-_](?:key|secret|token)"
)
#: `$secrets:mcp-client-secret`: a name that the module looks up in one of its inputs.
_LOOKUP_RE = re.compile(r"\$[a-z_]+:[\w./-]+")

#: `/prod/billing/api-token`: the path of a parameter, in lowercase words. A random value that
#: starts with a slash has capitals or digits in it.
_PARAMETER_PATH_RE = re.compile(r"(?:/[a-z]+(?:[-_.][a-z]+)*){2,}")

_ISSUED_KEY_NAME_RE = re.compile(r"(?:key|token)$", re.IGNORECASE)
_ACCESS_KEY_NAME_RE = re.compile(r"(?<!secret_)access_key$", re.IGNORECASE)


def is_no_key(name: str, value: str) -> bool:
    """Whether a key or a token is given a value nobody issued: `api_key = "test"`, which a
    provider that is only read needs, or the user name MinIO takes as an access key. A password is
    chosen by a person, and can be "test"."""
    if _ACCESS_KEY_NAME_RE.search(name):
        return value.isalpha() and len(value) < 16
    return _ISSUED_KEY_NAME_RE.search(name) is not None and value.lower() == "test"


def could_be_a_secret(value: str) -> tuple[float, bool]:
    """Whether a literal under a credential name could hold the credential: not a setting word
    such as a unit of time, not a reference to a secret manager, not a domain name, and not a
    connection string that leaves the password out."""
    folded = value.strip().lower()
    if folded in SETTING_WORDS:
        return 0.0, False
    if folded.startswith(SECRET_REFERENCE_PREFIXES):
        return 0.0, False
    # projects/123/secrets/db-password/versions/latest names a Google secret.
    if folded.startswith("projects/") and "/secrets/" in folded:
        return 0.0, False
    # https://vault-name.vault.azure.net/secrets/db-password names an Azure Key Vault secret.
    if ".vault.azure.net/secrets/" in folded:
        return 0.0, False
    if _DOMAIN_NAME_RE.fullmatch(value.strip()):
        return 0.0, False
    if _CREDENTIAL_VARIABLE_NAME_RE.fullmatch(value.strip()):
        return 0.0, False
    if _is_connection_string_without_credential(value.strip()):
        return 0.0, False
    if _NAME_OF_A_SECRET_RE.fullmatch(value.strip()) or _LOOKUP_RE.fullmatch(value.strip()):
        return 0.0, False
    if _PARAMETER_PATH_RE.fullmatch(value.strip()):
        return 0.0, False
    return 0.0, True


def byte_len(s: str) -> int:
    """Return UTF-8 byte length, matching Go's len(string)."""
    return len(s.encode("utf-8"))
