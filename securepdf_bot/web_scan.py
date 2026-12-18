"""One bounded scanner process per web job; stdout is the result protocol."""
from __future__ import annotations

import hashlib
import json
import os
import sys
from pathlib import Path

from .clamav import ClamAVClient
from .local_scan import LocalPDFScanner
from .web_store import public_report


def main() -> None:
    import resource
    resource.setrlimit(resource.RLIMIT_CPU, (90, 95))
    if sys.platform == 'linux':
        resource.setrlimit(resource.RLIMIT_AS, (512 * 1024**2, 512 * 1024**2))
    path = Path(sys.argv[1])
    host = os.environ.get('CLAMAV_HOST', '')
    scanner = LocalPDFScanner(
        clamav_client=ClamAVClient(host, port=int(os.environ.get('CLAMAV_PORT', '3310'))) if host else None,
        require_qpdf=True, require_clamav=True,
    )
    result = scanner.scan(path, file_name='PDF file', sha256=hashlib.sha256(path.read_bytes()).hexdigest())
    print(json.dumps(public_report(result.result)))


if __name__ == '__main__':
    main()
