"""Log tool calls, then verify the log and show that an edit is caught."""

import os
import tempfile
from pathlib import Path

from tool_logger import AuditLog, verify

os.environ.setdefault("TOOL_LOGGER_KEY", "example-key-use-a-real-secret")
path = Path(tempfile.mkdtemp()) / "tool-calls.jsonl"
log = AuditLog(path, hmac_key_env="TOOL_LOGGER_KEY")


@log.record
def get_user(user_id: str, api_token: str) -> str:
    return f"user {user_id}"


get_user("7", api_token="secret-value")
log.write("approval", "delete_user", {"approver": "kim"})

key = os.environ["TOOL_LOGGER_KEY"]
print(path.read_text().splitlines()[0][:110], "...")
print("intact:", verify(path, key=key).ok)

lines = path.read_text().splitlines()
lines[1] = lines[1].replace('"ok":true', '"ok":false')
path.write_text("\n".join(lines) + "\n")
print("after editing line 2:", [str(p) for p in verify(path, key=key).problems])
