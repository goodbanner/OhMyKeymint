"""Offline regression checks for pinned bridge dependency downloads."""

from email.utils import formatdate
import hashlib
import io
from pathlib import Path
import tempfile
import unittest
from unittest.mock import call, patch
from urllib.error import HTTPError, URLError

import build_engineer_bridge as bridge


class DownloadTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory(prefix="omk-download-test-")
        self.addCleanup(self.directory.cleanup)
        self.cache = Path(self.directory.name)
        self.name = "dependency.aar"
        self.url = "https://example.invalid/dependency.aar"
        self.raw = b"pinned dependency bytes"
        self.digest = hashlib.sha256(self.raw).hexdigest()
        self.cache_patch = patch.object(bridge, "CACHE", self.cache)
        self.cache_patch.start()
        self.addCleanup(self.cache_patch.stop)
        self.open_patch = patch.object(bridge.urllib.request, "urlopen")
        self.open = self.open_patch.start()
        self.addCleanup(self.open_patch.stop)
        self.sleep_patch = patch("time.sleep")
        self.sleep = self.sleep_patch.start()
        self.addCleanup(self.sleep_patch.stop)

    def download(self):
        return bridge.download(self.name, self.url, self.digest)

    def limited(self, retry_after=None):
        headers = {} if retry_after is None else {"Retry-After": retry_after}
        return HTTPError(self.url, 429, "Too Many Requests", headers, None)

    def test_valid_cache_avoids_network(self):
        (self.cache / self.name).write_bytes(self.raw)
        self.assertEqual(self.download(), self.raw)
        self.open.assert_not_called()
        self.sleep.assert_not_called()

    def test_valid_download_is_verified_and_cached(self):
        self.open.return_value = io.BytesIO(self.raw)
        self.assertEqual(self.download(), self.raw)
        self.open.assert_called_once_with(self.url, timeout=60)
        self.assertEqual((self.cache / self.name).read_bytes(), self.raw)
        self.sleep.assert_not_called()

    def test_rate_limit_then_success(self):
        self.open.side_effect = [self.limited(), io.BytesIO(self.raw)]
        self.assertEqual(self.download(), self.raw)
        self.assertEqual(self.open.call_args_list, [call(self.url, timeout=60)] * 2)
        self.sleep.assert_called_once_with(5)

    def test_fourth_attempt_can_succeed(self):
        self.open.side_effect = [self.limited() for _ in range(3)] + [io.BytesIO(self.raw)]
        self.assertEqual(self.download(), self.raw)
        self.assertEqual(self.open.call_count, 4)
        self.assertEqual(self.sleep.call_args_list, [call(5), call(10), call(20)])

    def test_persistent_rate_limit_is_bounded(self):
        self.open.side_effect = self.limited()
        with self.assertRaises(HTTPError):
            self.download()
        self.assertEqual(self.open.call_count, 4)
        self.assertEqual(self.sleep.call_args_list, [call(5), call(10), call(20)])
        self.assertFalse((self.cache / self.name).exists())

    def test_numeric_retry_after_is_respected(self):
        self.open.side_effect = [self.limited("17"), io.BytesIO(self.raw)]
        self.assertEqual(self.download(), self.raw)
        self.sleep.assert_called_once_with(17)

    def test_date_retry_after_is_respected(self):
        self.open.side_effect = [self.limited(formatdate(1030, usegmt=True)), io.BytesIO(self.raw)]
        with patch("time.time", return_value=1000):
            self.assertEqual(self.download(), self.raw)
        self.sleep.assert_called_once_with(30)

    def test_invalid_or_expired_retry_after_uses_backoff(self):
        for value in ("", "nonsense", "-1", formatdate(990, usegmt=True)):
            with self.subTest(value=value):
                self.open.reset_mock()
                self.sleep.reset_mock()
                self.open.side_effect = [self.limited(value), io.BytesIO(self.raw)]
                with patch("time.time", return_value=1000):
                    self.assertEqual(self.download(), self.raw)
                self.sleep.assert_called_once_with(5)
                cached = self.cache / self.name
                self.assertEqual(cached.resolve().parent, self.cache.resolve())
                cached.unlink()

    def test_excessive_retry_after_stops_without_an_early_retry(self):
        for value in ("61", formatdate(1061, usegmt=True)):
            with self.subTest(value=value):
                self.open.reset_mock()
                self.sleep.reset_mock()
                self.open.side_effect = self.limited(value)
                with patch("time.time", return_value=1000):
                    with self.assertRaises(HTTPError):
                        self.download()
                self.open.assert_called_once()
                self.sleep.assert_not_called()
                self.assertFalse((self.cache / self.name).exists())

    def test_other_http_errors_do_not_retry(self):
        self.open.side_effect = HTTPError(self.url, 404, "Not Found", {}, None)
        with self.assertRaises(HTTPError):
            self.download()
        self.open.assert_called_once()
        self.sleep.assert_not_called()

    def test_transport_errors_do_not_retry(self):
        self.open.side_effect = URLError("probe transport failure")
        with self.assertRaises(URLError):
            self.download()
        self.open.assert_called_once()
        self.sleep.assert_not_called()

    def test_download_digest_mismatch_is_never_cached(self):
        self.open.return_value = io.BytesIO(b"corrupt bytes")
        with self.assertRaisesRegex(ValueError, "Dependency digest mismatch"):
            self.download()
        self.open.assert_called_once()
        self.sleep.assert_not_called()
        self.assertFalse((self.cache / self.name).exists())

    def test_cached_digest_mismatch_fails_closed(self):
        path = self.cache / self.name
        path.write_bytes(b"corrupt cache")
        with self.assertRaisesRegex(ValueError, "Dependency digest mismatch"):
            self.download()
        self.open.assert_not_called()
        self.sleep.assert_not_called()
        self.assertEqual(path.read_bytes(), b"corrupt cache")


if __name__ == "__main__":
    unittest.main()
