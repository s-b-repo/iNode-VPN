"""Tiny persistent settings store for h3c-svpn.

Holds user-toggleable preferences that should survive across runs — currently
the CAPTCHA auto-solve/auto-retry behaviour. JSON under the XDG config dir
(``$XDG_CONFIG_HOME/h3csvpn/config.json``, default ``~/.config/h3csvpn``).
"""
from __future__ import annotations

import json
import os
from dataclasses import asdict, dataclass, fields


def config_path() -> str:
    base = os.environ.get("XDG_CONFIG_HOME") or os.path.expanduser("~/.config")
    return os.path.join(base, "h3csvpn", "config.json")


@dataclass
class Settings:
    # CAPTCHA: auto-solve via OCR and auto-retry on "Verify code error".
    auto_captcha: bool = True
    captcha_retries: int = 8         # max fresh-captcha attempts before giving up
    show_captcha: bool = True        # render the image in the terminal each try

    @classmethod
    def load(cls) -> "Settings":
        try:
            with open(config_path(), "r", encoding="utf-8") as f:
                data = json.load(f)
        except (OSError, ValueError):
            return cls()
        if not isinstance(data, dict):
            # A truncated/hand-edited file can hold any JSON value (list,
            # string, number...); fall back to defaults instead of crashing.
            return cls()
        known = {f.name for f in fields(cls)}
        s = cls(**{k: v for k, v in data.items() if k in known})
        s._coerce()
        return s

    def _coerce(self) -> None:
        """A hand-edited config must not produce a TypeError later (e.g.
        max(1, "8")). Coerce every field to its declared type."""
        self.auto_captcha = self._as_bool(self.auto_captcha, True)
        self.show_captcha = self._as_bool(self.show_captcha, True)
        try:
            self.captcha_retries = int(self.captcha_retries)
        except (TypeError, ValueError):
            self.captcha_retries = 8
        self.captcha_retries = max(1, self.captcha_retries)

    @staticmethod
    def _as_bool(v, default: bool) -> bool:
        if isinstance(v, bool):
            return v
        if isinstance(v, str):
            return v.strip().lower() in ("1", "true", "yes", "on")
        try:
            return bool(int(v))
        except (TypeError, ValueError):
            return default

    def save(self) -> None:
        path = config_path()
        os.makedirs(os.path.dirname(path), exist_ok=True)
        import tempfile
        fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path) or ".",
                                    prefix=".h3csvpn.tmp.")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(asdict(self), f, indent=2)
                f.write("\n")
            os.replace(tmp, path)
        except Exception:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise
