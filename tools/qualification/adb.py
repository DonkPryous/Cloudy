"""Device-scoped ADB commands and owned reverse mappings."""

from contextlib import contextmanager
import re
import shutil
import subprocess
import sys
from pathlib import Path

SERIAL = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,63}\Z")


class Adb:
    def __init__(self, serial, executable=None):
        if not SERIAL.fullmatch(serial):
            raise ValueError("ADB serial is invalid.")
        windows_adb = Path("C:/platform-tools/adb.exe")
        self.executable = executable or (
            str(windows_adb) if sys.platform == "win32" and windows_adb.is_file() else shutil.which("adb")
        )
        if not self.executable:
            raise ValueError("ADB is unavailable.")
        self.serial = serial

    def command(self, *args, data=None, timeout=60):
        return subprocess.run(
            [self.executable, "-s", self.serial, *map(str, args)], input=data,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout, check=False,
        )

    def require(self, *args, data=None, timeout=60):
        result = self.command(*args, data=data, timeout=timeout)
        if result.returncode:
            raise ValueError(f"ADB {args[0]} failed with status {result.returncode}.")
        return result.stdout

    def ready(self):
        if self.require("get-state").strip() != b"device":
            raise ValueError("ADB target is not ready.")

    @contextmanager
    def reverse(self, port):
        self.ready()
        address = f"tcp:{port}"
        self.require("reverse", "--no-rebind", address, address)
        try:
            yield
        finally:
            self.require("reverse", "--remove", address)
