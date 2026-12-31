"""Internal entry point for one local APK inspection."""

import json
import sys
from pathlib import Path
from threading import Event, Thread
from typing import BinaryIO

from droidtect.app.apk_protocol import MAX_REPLY_BYTES, MAX_REQUEST_BYTES, encode_reply
from droidtect.app.apk_service import inspect_apk
from droidtect.domain.apk import ApkErrorCode, ApkInspectionError


def _watch_cancellation(requests: BinaryIO, cancellation: Event) -> None:
    if requests.read(1):
        cancellation.set()


def main() -> None:
    requests = open(sys.stdin.fileno(), "rb", buffering=0, closefd=False)
    cancellation = Event()
    try:
        request = requests.readline(MAX_REQUEST_BYTES + 1)
        if not request.endswith(b"\n") or len(request) > MAX_REQUEST_BYTES:
            raise ValueError("Invalid request")
        selected_path = Path(json.loads(request)["path"])
        Thread(
            target=_watch_cancellation, args=(requests, cancellation), daemon=True
        ).start()
        response = encode_reply(inspect_apk(selected_path, cancellation=cancellation))
        if len(response) > MAX_REPLY_BYTES:
            raise ApkInspectionError(
                ApkErrorCode.RESOURCE_LIMIT,
                "The APK metadata exceeds the import limit.",
            )
    except ApkInspectionError as error:
        response = encode_reply(error)
    except Exception:
        response = encode_reply(
            ApkInspectionError(
                ApkErrorCode.WORKER_FAILED,
                "Droidtect could not inspect the selected APK.",
            )
        )
    sys.stdout.buffer.write(response)
    sys.stdout.buffer.flush()


if __name__ == "__main__":
    main()
