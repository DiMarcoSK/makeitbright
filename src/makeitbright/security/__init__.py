"""Security-critical, load-bearing helpers: redaction, HMAC fingerprinting,
safe path handling and secret-safe exception formatting.

Nothing outside this package should format a secret, a raw exception, or an
untrusted filesystem path for logs/reports/DB display fields on its own --
route it through here first.
"""
