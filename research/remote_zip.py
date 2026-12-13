"""Bounded HTTP range reader for immutable Hugging Face ZIP feature archives."""

import io
import urllib.request
import time


class RemoteZip(io.RawIOBase):
    def __init__(self, url, block=2 * 1024 * 1024):
        self.url, self.block, self.pos, self.cache = url, block, 0, {}
        data, content_range = self._fetch("bytes=-65536")
        self.size = int(content_range.split("/")[-1])
        self.tail_start = self.size - len(data)
        self.tail = data
        self.transferred = len(data)

    def _fetch(self, range_value):
        for attempt in range(4):
            try:
                req = urllib.request.Request(
                    self.url + "?range=" + range_value.replace("=", ""),
                    headers={"Range": range_value},
                )
                with urllib.request.urlopen(req, timeout=90) as r:
                    cr = r.headers.get("Content-Range", "")
                    if r.status != 206 or not cr.startswith("bytes "):
                        raise IOError("Server did not honor byte range")
                    data = r.read(self.block + 65537)
                    start, end = map(int, cr.split(" ")[1].split("/")[0].split("-"))
                    if len(data) != end - start + 1 or len(data) > self.block + 65536:
                        raise IOError("Invalid range length")
                    return data, cr
            except Exception:
                if attempt == 3:
                    raise
                time.sleep(1 + attempt)

    def seekable(self):
        return True

    def readable(self):
        return True

    def tell(self):
        return self.pos

    def seek(self, offset, whence=0):
        self.pos = (
            offset
            if whence == 0
            else self.pos + offset
            if whence == 1
            else self.size + offset
        )
        if self.pos < 0:
            raise ValueError("negative seek")
        return self.pos

    def read(self, n=-1):
        n = self.size - self.pos if n < 0 else min(n, self.size - self.pos)
        chunks = []
        while n > 0:
            if self.pos >= self.tail_start:
                data = self.tail[
                    self.pos - self.tail_start : self.pos - self.tail_start + n
                ]
            else:
                start = (self.pos // self.block) * self.block
                if start not in self.cache:
                    end = min(start + self.block, self.size) - 1
                    data, cr = self._fetch(f"bytes={start}-{end}")
                    if not cr.startswith(f"bytes {start}-{end}/"):
                        raise IOError("Wrong range")
                    self.cache = {start: data}
                    self.transferred += len(data)
                data = self.cache[start][self.pos - start : self.pos - start + n]
            if not data:
                break
            chunks.append(data)
            self.pos += len(data)
            n -= len(data)
        return b"".join(chunks)
