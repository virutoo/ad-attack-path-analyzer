"""The API's upload reader must cap memory use before returning data."""

from __future__ import annotations

import asyncio

from ad_attack_path_analyzer.api.uploads import read_bounded_upload


def test_bounded_upload_reads_exactly_limit_plus_one_bytes() -> None:
    class FakeUpload:
        requested_size: int | None = None

        async def read(self, size: int = -1) -> bytes:
            self.requested_size = size
            return b"x" * size

    upload = FakeUpload()

    data = asyncio.run(read_bounded_upload(upload, max_bytes=32))

    assert len(data) == 33
    assert upload.requested_size == 33
