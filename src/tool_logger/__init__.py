"""tool-logger: tamper-evident audit logs for AI agent tool calls. Zero dependencies."""

from tool_logger._records import DEFAULT_REDACT_KEYS, FORMAT_VERSION, REDACTED, LogError, Redactor, key_id, record_hash
from tool_logger._version import __version__
from tool_logger.log import AuditLog
from tool_logger.sink import LoggerSink
from tool_logger.verifier import Problem, Report, log_files, verify, verify_many

__all__ = [
    "DEFAULT_REDACT_KEYS",
    "FORMAT_VERSION",
    "REDACTED",
    "AuditLog",
    "LogError",
    "LoggerSink",
    "Problem",
    "Redactor",
    "Report",
    "__version__",
    "key_id",
    "log_files",
    "record_hash",
    "verify",
    "verify_many",
]
