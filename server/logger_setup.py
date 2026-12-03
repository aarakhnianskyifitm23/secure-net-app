"""JSON-журнал подій (JSON Lines): один об'єкт на рядок, секрети маскуються."""
import json
import os
import threading
import time

LOG_PATH = os.environ.get("APP_LOG", os.path.join(os.path.dirname(os.path.abspath(__file__)), "logs", "app.jsonl"))
SECRET_FIELDS = {"password", "token", "authorization", "secret", "otp", "code", "totp_secret", "access_token"}
_lock = threading.Lock()


def log_event(event, level="INFO", **fields):
    """Записує подію: час (UTC), рівень, тип події та параметри."""
    record = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "level": level, "event": event}
    for key, value in fields.items():
        if value is not None:
            record[key] = "***" if key.lower() in SECRET_FIELDS else value
    line = json.dumps(record, ensure_ascii=False)
    with _lock:
        os.makedirs(os.path.dirname(LOG_PATH), exist_ok=True)
        with open(LOG_PATH, "a", encoding="utf-8") as f:
            f.write(line + "\n")
