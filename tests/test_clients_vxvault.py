#!/usr/bin/python
# -*- coding: UTF-8 -*-
import hashlib
import io
import os
from base64 import b64encode
from pyzipper import AESZipFile, WZ_AES, ZIP_DEFLATED
from requests import Response
from tempfile import TemporaryDirectory
from unittest import mock, TestCase

from malsearch import get_samples_feed, VXVault
from malsearch.clients.__common__ import API


KEY = "user:password"
HEADERS = {'Authorization': f"Basic {b64encode(KEY.encode()).decode()}"}
DATA = b"MZ fake sample"
HASH, OTHER = hashlib.md5(DATA).hexdigest(), hashlib.md5(b"other").hexdigest()
PAGE = "".join(f"<TD><a href='ViriList.php?MD5={h.upper()}'>{h.upper()}</a></TD>" for h in [HASH, OTHER, HASH]).encode()


def _response(content=b"", status=200, reason="OK"):
    r = Response()
    r.status_code, r._content, r.reason = status, content, reason
    return r


def _zip(data):
    with io.BytesIO() as buffer:
        with AESZipFile(buffer, 'w', compression=ZIP_DEFLATED, encryption=WZ_AES) as z:
            z.setpassword(b"infected")
            z.writestr("sample.exe", data)
        return buffer.getvalue()


class TestVXVault(TestCase):
    def setUp(self):
        API._disabled.clear()
        self.addCleanup(API._disabled.clear)
        self._tmp = TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = self._tmp.name

    def test_download(self):
        with mock.patch("requests.get", return_value=_response(_zip(DATA))) as get:
            VXVault(api_key=KEY, output_dir=self.tmp).get_file_by_hash(HASH)
        get.assert_called_once_with(f"http://vxvault.net/files/{HASH.upper()}.zip", params=None, headers=HEADERS)
        with open(os.path.join(self.tmp, HASH), 'rb') as f:
            self.assertEqual(f.read(), DATA)

    def test_errors(self):
        with mock.patch("requests.get", return_value=_response(b"", 404, "Not Found")):
            self.assertRaises(HashNotFoundError, VXVault(api_key=KEY).get_file_by_hash, HASH)
        with mock.patch("requests.get", return_value=_response(_zip(b"tampered"))):
            self.assertRaises(HashMismatchError, VXVault(api_key=KEY).get_file_by_hash, HASH)
        with mock.patch("requests.get", return_value=_response(b"", 401, "Unauthorized")), \
             self.assertLogs("malsearch", "WARNING"):
            self.assertRaises(ServiceUnavailable, VXVault(api_key=KEY).get_file_by_hash, HASH)
        self.assertIn("vxvault", API._disabled)

    def test_unsupported_hash(self):
        with mock.patch("requests.get") as get:
            self.assertRaises(ValueError, VXVault(api_key=KEY).get_file_by_hash, "0" * 64)
        get.assert_not_called()

    def test_feed(self):
        with open(conf := os.path.join(self.tmp, "malsearch.conf"), 'w') as f:
            f.write(f"[API keys]\nvxvault = {KEY}\n")
        with mock.patch("requests.get", return_value=_response(PAGE)) as get:
            self.assertEqual(list(get_samples_feed(config=conf)), [HASH, OTHER])
        get.assert_called_once_with("http://vxvault.net/ViriList.php", params={'s': 0, 'm': 100}, headers=HEADERS)

