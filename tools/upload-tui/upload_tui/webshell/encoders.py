"""Parameter/output encoding wrappers (skeleton syntax only).

Nothing here base64-decodes or executes user data.  The functions only build
PHP source fragments around an already-existing expression.  For languages
that do not support an encoding in this release, the registry hides the option
and the builder falls back to ``none``.
"""

from __future__ import annotations


def wrap_param(expr: str, encoding: str) -> str:
    """Wrap a PHP parameter expression with an encoding skeleton."""
    if encoding == "none" or not encoding:
        return expr
    if encoding == "base64":
        return f"base64_decode({expr})"
    if encoding == "hex":
        return f"hex2bin({expr})"
    if encoding == "gzinflate":
        return f"gzinflate(base64_decode({expr}))"
    if encoding == "rot13":
        return f"str_rot13({expr})"
    if encoding == "xor":
        return f"__XOR_FUNC__(base64_decode({expr}), '__XOR_KEY__')"
    if encoding == "strrev":
        return f"strrev({expr})"
    return expr


def wrap_output(call_expression: str, output_encoding: str) -> str:
    """Build an echo statement around a call expression (PHP)."""
    if output_encoding == "base64":
        return f"echo base64_encode({call_expression});"
    if output_encoding == "hex":
        return f"echo bin2hex({call_expression});"
    return f"{call_expression};"
