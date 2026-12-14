"""tool-logger: tamper-evident audit logs for AI agent tool calls. Zero dependencies."""

from tool_logger._records import DEFAULT_REDACT_KEYS, REDACTED, LogError, Redactor, record_hash
from tool_logger._version import __version__
from tool_logger.log import AuditLog
from tool_logger.sink import LoggerSink
from tool_logger.verifier import Problem, Report, verify

__all__ = [
    "DEFAULT_REDACT_KEYS",
    "REDACTED",
    "AuditLog",
    "LogError",
    "LoggerSink",
    "Problem",
    "Redactor",
    "Report",
    "__version__",
    "record_hash",
    "verify",
]
