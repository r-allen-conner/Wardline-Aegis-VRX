"""Tests always use a throwaway database and never go online."""
import os
import socket
import sys
import tempfile

os.environ["DATABASE_URL"] = "sqlite:///" + tempfile.mkdtemp().replace("\\", "/") + "/test.db"


os.environ["WARDLINE_LOCK_FILE"] = os.path.join(tempfile.mkdtemp(), "lockouts.json")


def _offline(*args, **kwargs):
    raise OSError("tests run offline")


socket.getaddrinfo = _offline
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
