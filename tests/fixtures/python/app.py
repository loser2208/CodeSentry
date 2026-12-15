import hashlib
import pickle
import subprocess

import requests


def archive(user_dir: str) -> None:
    subprocess.run(f"tar czf /tmp/out.tgz {user_dir}", shell=True, check=True)


def load_session(blob: bytes):
    return pickle.loads(blob)


def checksum(data: bytes) -> str:
    return hashlib.md5(data).hexdigest()


def fetch(url: str) -> str:
    return requests.get(url, verify=False, timeout=5).text
