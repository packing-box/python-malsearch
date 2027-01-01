#!/usr/bin/python
# -*- coding: UTF-8 -*-
import hashlib
import io
import os
from pyzipper import AESZipFile, WZ_AES, ZIP_DEFLATED
from requests import Response
from tempfile import TemporaryDirectory
from unittest import mock, TestCase
from urllib.parse import unquote

from malsearch import Contagio, get_samples_feed
from malsearch.clients import __common__ as common


URL = "https://s3.amazonaws.com/contagio.deependresearch.org/"
SCHEME = "pwd-{last}-{name}"
WIN, LIN = b"MZ fake sample", b"\x7fELF fake sample"
HWIN, HLIN = hashlib.sha256(WIN).hexdigest(), hashlib.md5(LIN).hexdigest()


def _zip(files, password):
    with io.BytesIO() as buffer:
        with AESZipFile(buffer, 'w', compression=ZIP_DEFLATED, encryption=WZ_AES) as z:
            z.setpassword(password)
            for name, data in files.items():
                z.writestr(name, data)
        return buffer.getvalue()


ARCHIVES = {"APT/Some Samples.zip": _zip({f"x/{HWIN}": WIN, "x/report.pdf": b"%PDF-"}, b"pwd-s-Some Samples"),
            "crime/Lin+2.zip": _zip({f"{HLIN}_bot": LIN}, b"pwd-2-Lin+2"), "crime/read.pdf": b"%PDF-"}


def _get(url, params=None, headers=None):
    r = Response()
    r.status_code, r.reason = 200, "OK"
    if url == URL:
        # one file per page
        i = int(params.get('continuation-token', 0))
        key = list(ARCHIVES)[i]
        token = f"<NextContinuationToken>{i + 1}</NextContinuationToken>" if i + 1 < len(ARCHIVES) else ""
        r._content = f"""<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">{token}<Contents><Key>{key}</Key>
                         <ETag>"{i}"</ETag><Size>{len(ARCHIVES[key])}</Size></Contents></ListBucketResult>""".encode()
    else:
        start, end = map(int, headers['Range'].removeprefix("bytes=").split("-"))
        r.status_code, r._content = 206, ARCHIVES[unquote(url.removeprefix(URL))][start:end+1]
    return r


class TestContagio(TestCase):
    def setUp(self):
        common.API._disabled.clear()
        common.API._missing_key.clear()
        Contagio._samples = None
        self.addCleanup(setattr, Contagio, "_samples", None)
        self._tmp = TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = self._tmp.name
        p = mock.patch.object(common, "_cache_file", return_value=os.path.join(self.tmp, "contagio.json"))
        p.start()
        self.addCleanup(p.stop)

    def test_download(self):
        with mock.patch("requests.get", side_effect=_get) as get:
            for h, data in [(HWIN, WIN), (HLIN, LIN)]:
                Contagio(api_key=SCHEME, output_dir=self.tmp).get_file_by_hash(h)
                with open(os.path.join(self.tmp, h), 'rb') as f:
                    self.assertEqual(f.read(), data)
            self.assertRaises(HashNotFoundError, Contagio(api_key=SCHEME).get_file_by_hash, "0" * 64)
        # the password scheme is never sent
        self.assertNotIn("pwd-", str(get.call_args_list))

    def test_wrong_password(self):
        with mock.patch("requests.get", side_effect=_get):
            with self.assertRaisesRegex(ServiceUnavailable, "cannot decrypt Some Samples.zip"):
                Contagio(api_key="wrong", output_dir=self.tmp).get_file_by_hash(HWIN)
        self.assertFalse(os.path.exists(os.path.join(self.tmp, HWIN)))

    def test_no_password(self):
        with mock.patch("requests.get") as get, self.assertLogs("malsearch", "WARNING"):
            self.assertRaises(ServiceUnavailable, Contagio().get_file_by_hash, HWIN)
        get.assert_not_called()

    def test_feed(self):
        with open(conf := os.path.join(self.tmp, "malsearch.conf"), 'w') as f:
            f.write("[API keys]\ncontagio = pwd\n")
        with mock.patch("requests.get", side_effect=_get):
            self.assertEqual(sorted(get_samples_feed(config=conf)), sorted([HWIN, HLIN]))

