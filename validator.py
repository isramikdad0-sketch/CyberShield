"""
validator.py - Safe URL Validation & Sanitization Module for CyberShield.

Purpose:
    Validates user-submitted URLs *offline* before passing them to the phishing
    detection engine. It NEVER opens network connections, resolves DNS, visits
    websites, or executes submitted content.

Key Responsibilities:
    1. Reject empty, oversized, malformed, or dangerous non-web URLs.
    2. Normalize URLs missing a scheme (e.g., 'example.com' -> 'http://example.com')
       while flagging that HTTP was assumed.
    3. Safely parse URL components with Python's built-in `urllib.parse`.
    4. Extract readable domain parts (subdomain, registered domain, TLD).
    5. Redact sensitive query parameters (like passwords or tokens) before
       storing scan results in SQLite.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import ipaddress
import re
from typing import Dict, List, Optional, Tuple
from urllib.parse import ParseResult, parse_qsl, urlencode, urlparse, urlunparse

# Maximum safe URL length accepted by most modern browsers and servers.
MAX_URL_LENGTH = 2048

# Only standard web schemes are allowed for website phishing analysis.
ALLOWED_SCHEMES = {"http", "https"}

# Common multi-part public suffixes so we don't mistakenly treat 'co' in 'example.co.uk'
# as a registered domain or inflate subdomain counts.
MULTI_PART_TLDS = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "net.uk",
    "com.au", "net.au", "org.au", "edu.au", "gov.au",
    "co.in", "net.in", "org.in", "gov.in", "ac.in", "res.in",
    "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp",
    "com.br", "org.br", "gov.br", "net.br",
    "co.nz", "org.nz", "govt.nz",
    "co.za", "org.za", "gov.za",
    "com.sg", "com.hk", "com.cn", "com.mx", "com.tr",
    "co.kr", "eu.org",
}

# Query parameter names that may contain sensitive secrets or personal tokens.
# Their values are scrubbed to '[REDACTED]' before persisting to scan history.
SENSITIVE_PARAM_NAMES = {
    "password", "passwd", "pwd", "pass", "passcode",
    "token", "access_token", "refresh_token", "id_token", "auth_token",
    "api_key", "apikey", "key", "secret", "client_secret",
    "auth", "authorization", "session", "sessionid", "sid", "jsessionid",
    "otp", "pin", "ssn", "cvv", "cc", "card", "cardnumber",
    "private_key", "bearer",
}

# Regex for a valid DNS label (letters, digits, hyphens; cannot start/end with hyphen).
# Underscores are occasionally seen in weird subdomains/phishing hosts, so we catch
# hostname sanity cleanly while allowing punycode ('xn--...').
DOMAIN_LABEL_RE = re.compile(r"^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$")

# Regex to detect an explicit URI scheme at the start of input (e.g., 'javascript:', 'ftp://').
SCHEME_PREFIX_RE = re.compile(r"^([a-zA-Z][a-zA-Z0-9+.-]*):")

# Control characters (ASCII 0x00-0x1F and 0x7F) are never valid in normal web URLs.
CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")

# Detects potential hex/octal IPv4 obfuscation (e.g. 0xc0.0xa8.0x01.0x01 or 0300.0250.0001.0001).
OBFUSCATED_IPV4_RE = re.compile(
    r"^(?:0x[0-9a-fA-F]+|0[0-7]+|\d+)(?:\.(?:0x[0-9a-fA-F]+|0[0-7]+|\d+)){3}$"
)


@dataclass
class ValidationResult:
    """Structured result returned by `validate_url()`."""

    is_valid: bool
    original_url: str
    normalized_url: str = ""
    parsed: Optional[ParseResult] = None
    error_message: str = ""
    scheme_assumed: bool = False
    warnings: List[str] = field(default_factory=list)
    components: Dict[str, object] = field(default_factory=dict)


def _is_valid_ip(hostname: str) -> bool:
    """Return True if `hostname` is a valid IPv4, IPv6, or obfuscated numeric IP."""
    clean = hostname.strip("[]")
    try:
        ipaddress.ip_address(clean)
        return True
    except ValueError:
        pass

    # Decimal integer IP (e.g., http://3232235777/login -> 192.168.1.1)
    if clean.isdigit():
        value = int(clean)
        if 0 <= value <= 0xFFFFFFFF:
            return True

    # Single hexadecimal IP (e.g., http://0xc0a80101/)
    if clean.lower().startswith("0x") and len(clean) <= 10:
        try:
            value = int(clean, 16)
            if 0 <= value <= 0xFFFFFFFF:
                return True
        except ValueError:
            pass

    # Dotted hex/octal/mixed IPv4 notation (e.g., 0xc0.0xa8.0x00.0x01)
    if OBFUSCATED_IPV4_RE.match(clean):
        parts = clean.split(".")
        octets = []
        for part in parts:
            try:
                if part.lower().startswith("0x"):
                    val = int(part, 16)
                elif part.startswith("0") and len(part) > 1:
                    val = int(part, 8)
                else:
                    val = int(part, 10)
            except ValueError:
                return False
            if not (0 <= val <= 255):
                return False
            octets.append(val)
        return len(octets) == 4

    return False


def _is_valid_domain(hostname: str) -> bool:
    """
    Validate a standard domain name (e.g., 'example.com', 'sub.site.co.uk', 'localhost').

    Notes:
        - Trailing dots (e.g., 'example.com.') are tolerated for DNS compatibility.
        - Standard domains must contain at least one dot and a valid alphabetic/punycode TLD.
    """
    if hostname.lower() == "localhost":
        return True

    host = hostname[:-1] if hostname.endswith(".") else hostname
    if not host or len(host) > 253 or "." not in host:
        return False

    if ".." in host:
        return False

    labels = host.split(".")
    for label in labels:
        if not DOMAIN_LABEL_RE.match(label):
            return False

    tld = labels[-1]
    # Top-level domains must be alphabetic (min 2 chars) or valid punycode ('xn--...').
    if tld.lower().startswith("xn--"):
        return len(tld) >= 6
    return len(tld) >= 2 and tld.isalpha()


def split_domain_parts(hostname: str) -> Tuple[str, str, str]:
    """
    Split a domain hostname into `(subdomain, registered_domain, tld)`.

    Example:
        'login.mail.example.co.uk' -> ('login.mail', 'example.co.uk', 'co.uk')
        'www.github.com'           -> ('www', 'github.com', 'com')
        '192.168.1.1'              -> ('', '192.168.1.1', '')
    """
    if not hostname:
        return "", "", ""

    clean_host = hostname.strip("[]").rstrip(".").lower()

    if _is_valid_ip(clean_host) or clean_host == "localhost":
        return "", clean_host, ""

    labels = clean_host.split(".")
    if len(labels) < 2:
        return "", clean_host, ""

    # Check if the last two labels form a known multi-part TLD (e.g., 'co.uk').
    last_two = ".".join(labels[-2:])
    if len(labels) >= 3 and last_two in MULTI_PART_TLDS:
        tld = last_two
        registered_domain = ".".join(labels[-3:])
        subdomain = ".".join(labels[:-3])
    else:
        tld = labels[-1]
        registered_domain = ".".join(labels[-2:])
        subdomain = ".".join(labels[:-2])

    return subdomain, registered_domain, tld


def redact_sensitive_params(url: str) -> Tuple[str, bool, List[str]]:
    """
    Replace values of sensitive query parameters with `[REDACTED]`.

    Returns:
        `(sanitized_url, was_redacted, redacted_param_names)`

    Security Benefit:
        Prevents accidentally storing passwords, session tokens, or API keys
        inside the local SQLite scan history database.
    """
    try:
        parsed = urlparse(url)
        if not parsed.query:
            return url, False, []

        pairs = parse_qsl(parsed.query, keep_blank_values=True)
        sanitized_pairs = []
        redacted_names: List[str] = []

        for key, value in pairs:
            key_lower = key.lower()
            if key_lower in SENSITIVE_PARAM_NAMES and value:
                sanitized_pairs.append((key, "[REDACTED]"))
                if key not in redacted_names:
                    redacted_names.append(key)
            else:
                sanitized_pairs.append((key, value))

        if not redacted_names:
            return url, False, []

        new_query = urlencode(sanitized_pairs, doseq=True)
        sanitized_url = urlunparse(parsed._replace(query=new_query))
        return sanitized_url, True, redacted_names
    except Exception:
        # Fail safely: never crash during redaction.
        return url, False, []


def _extract_port_safely(parsed: ParseResult) -> Tuple[Optional[int], bool]:
    """
    Safely read the port number from a parsed URL without crashing on malformed
    authority strings (e.g., 'https://user:pass@evil.com' or invalid port values).

    Returns:
        `(port_number_or_none, has_invalid_port)`
    """
    try:
        return parsed.port, False
    except ValueError:
        return None, True


def _extract_host_after_at(netloc: str) -> str:
    """Extract the real destination host (everything after the final '@')."""
    host_part = netloc.rsplit("@", 1)[-1]
    if host_part.startswith("["):
        end = host_part.find("]")
        return host_part[: end + 1] if end != -1 else host_part
    return host_part.split(":", 1)[0]


def validate_url(raw_url: str) -> ValidationResult:
    """
    Validate and normalize a user-submitted URL safely without making network calls.

    Steps:
        1. Type check, whitespace trim, and empty check.
        2. Length and control-character safety checks.
        3. Scheme validation (only http and https allowed).
        4. Structure parsing with `urllib.parse.urlparse`.
        5. Hostname validation (domain name or IP address) and port check.
        6. Safe extraction of URL anatomy metadata for UI display and detection.
    """
    if not isinstance(raw_url, str):
        return ValidationResult(
            is_valid=False,
            original_url="",
            error_message="Please enter a valid URL as text.",
        )

    cleaned = raw_url.strip()
    if not cleaned:
        return ValidationResult(
            is_valid=False,
            original_url=raw_url,
            error_message="URL cannot be empty. Please paste a website link to scan.",
        )

    if len(cleaned) > MAX_URL_LENGTH:
        return ValidationResult(
            is_valid=False,
            original_url=cleaned[:120] + "...",
            error_message=f"URL is too long ({len(cleaned)} characters). Maximum supported length is {MAX_URL_LENGTH}.",
        )

    if CONTROL_CHAR_RE.search(cleaned):
        return ValidationResult(
            is_valid=False,
            original_url=cleaned,
            error_message="URL contains invalid control characters.",
        )

    if any(ch.isspace() for ch in cleaned):
        return ValidationResult(
            is_valid=False,
            original_url=cleaned,
            error_message="Malformed URL: spaces are not allowed inside a website URL.",
        )

    warnings: List[str] = []
    scheme_assumed = False
    normalized = cleaned

    # Check if the user supplied an explicit scheme like 'https:', 'javascript:', or 'htp://'.
    scheme_match = SCHEME_PREFIX_RE.match(cleaned)
    if scheme_match:
        scheme = scheme_match.group(1).lower()
        if scheme not in ALLOWED_SCHEMES:
            # Handle common beginner mistake like 'localhost:8000' or 'example.com:8080/path'
            # only if the part before ':' looks like a valid host and is followed by digits.
            after_colon = cleaned[len(scheme_match.group(1)) + 1 :]
            if re.match(r"^\d{1,5}(?:[/?#]|$)", after_colon) and (
                scheme == "localhost" or "." in scheme
            ):
                normalized = f"http://{cleaned}"
                scheme_assumed = True
                warnings.append("No http:// or https:// scheme was provided, so http:// was assumed for analysis.")
            else:
                return ValidationResult(
                    is_valid=False,
                    original_url=cleaned,
                    error_message=(
                        f"Unsupported or unsafe URL scheme '{scheme}:'. "
                        "CyberShield only scans web URLs using http:// or https://."
                    ),
                )
        else:
            # Ensure standard 'scheme://' separator is present (reject 'http:example.com').
            if not cleaned.lower().startswith(f"{scheme}://"):
                return ValidationResult(
                    is_valid=False,
                    original_url=cleaned,
                    error_message=f"Malformed URL: expected '{scheme}://' followed by a website domain.",
                )
    else:
        # Reject protocol-relative or slash-only inputs like '/login' or '///evil.com'
        if cleaned.startswith("/"):
            return ValidationResult(
                is_valid=False,
                original_url=cleaned,
                error_message="Malformed URL: please include a full domain name (e.g., https://example.com).",
            )
        normalized = f"http://{cleaned}"
        scheme_assumed = True
        warnings.append(
            "No scheme (http:// or https://) was entered, so http:// was assumed for analysis. "
            "Missing HTTPS increases risk."
        )

    # Parse safely using Python's standard urllib.parse library.
    try:
        parsed = urlparse(normalized)
    except ValueError as exc:
        return ValidationResult(
            is_valid=False,
            original_url=cleaned,
            error_message=f"Malformed URL could not be parsed: {exc}",
        )

    if not parsed.netloc:
        return ValidationResult(
            is_valid=False,
            original_url=cleaned,
            error_message="Malformed URL: missing domain name or IP address.",
        )

    # Check port safely (note: ValueError happens for out-of-range or non-numeric ports).
    port, invalid_port = _extract_port_safely(parsed)
    if invalid_port:
        return ValidationResult(
            is_valid=False,
            original_url=cleaned,
            error_message="Malformed URL: contains an invalid port number (ports must be between 1 and 65535).",
        )
    if port is not None and not (1 <= port <= 65535):
        return ValidationResult(
            is_valid=False,
            original_url=cleaned,
            error_message=f"Malformed URL: port {port} is outside the valid range (1-65535).",
        )

    # Extract actual destination host (handles '@' deception cleanly).
    hostname = parsed.hostname or _extract_host_after_at(parsed.netloc)
    if not hostname:
        return ValidationResult(
            is_valid=False,
            original_url=cleaned,
            error_message="Malformed URL: could not identify a valid destination hostname.",
        )

    # Handle bracketed IPv6 hostnames cleanly.
    is_ip = _is_valid_ip(hostname)
    is_domain = _is_valid_domain(hostname)

    if not is_ip and not is_domain:
        return ValidationResult(
            is_valid=False,
            original_url=cleaned,
            error_message=(
                f"Malformed hostname '{hostname}'. Please enter a valid domain name "
                "(e.g., https://example.com) or IP address (e.g., http://192.168.1.1)."
            ),
        )

    # Extract structured anatomy for both the UI and detector.
    subdomain, registered_domain, tld = split_domain_parts(hostname)
    query_params = parse_qsl(parsed.query, keep_blank_values=True) if parsed.query else []
    sanitized_url, was_redacted, redacted_params = redact_sensitive_params(normalized)

    if was_redacted:
        warnings.append(
            "Sensitive query parameter(s) detected and redacted before saving to history: "
            + ", ".join(redacted_params)
        )

    components: Dict[str, object] = {
        "scheme": parsed.scheme.lower(),
        "netloc": parsed.netloc,
        "hostname": hostname.lower(),
        "subdomain": subdomain,
        "registered_domain": registered_domain,
        "tld": tld,
        "port": port,
        "path": parsed.path or "/",
        "query": parsed.query,
        "query_param_count": len(query_params),
        "fragment": parsed.fragment,
        "length": len(normalized),
        "is_ip": is_ip,
        "has_at_in_authority": "@" in parsed.netloc,
        "has_at_in_url": "@" in normalized,
        "sanitized_url": sanitized_url,
        "url_redacted": was_redacted,
        "redacted_params": redacted_params,
    }

    return ValidationResult(
        is_valid=True,
        original_url=cleaned,
        normalized_url=normalized,
        parsed=parsed,
        scheme_assumed=scheme_assumed,
        warnings=warnings,
        components=components,
    )
