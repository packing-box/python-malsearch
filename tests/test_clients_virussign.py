#!/usr/bin/python
# -*- coding: UTF-8 -*-
import hashlib
import io
import json
import os
import zipfile
from requests import Response
from tempfile import TemporaryDirectory
from unittest import mock, TestCase

from malsearch import get_samples_feed, VirusSign
from malsearch.clients import __common__ as common


TREE = "https://api.github.com/repos/VirusSign/malware-samples/git/trees/HEAD"
# incompressible, so that the archive is larger than the buffers used for reading it
SAMPLES = [b"MZ" + os.urandom(300000), b"\x7fELF" + os.urandom(1000)]
HASHES = [hashlib.md5(s).hexdigest() for s in SAMPLES]


def _zip(files):
    with io.BytesIO() as buffer:
        with zipfile.ZipFile(buffer, 'w', zipfile.ZIP_DEFLATED) as z:
            for name, data in files.items():
                z.writestr(name, data)
        return buffer.getvalue()


ZIP = _zip({f"virussign.com_{h}.vir": s for h, s in zip(HASHES, SAMPLES)})


class TestVirusSign(TestCase):
    def setUp(self):
        common.API._disabled.clear()
        VirusSign._samples = None
        self.addCleanup(setattr, VirusSign, "_samples", None)
        self._tmp = TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = self._tmp.name
        p = mock.patch.object(common, "_cache_file", return_value=os.path.join(self.tmp, "virussign.json"))
        p.start()
        self.addCleanup(p.stop)
        self.zip, self.sha, self.ranges, self.read = ZIP, "1", True, 0

    def _get(self, url, params=None, headers=None):
        r = Response()
        r.status_code, r.reason = 200, "OK"
        if url == TREE:
            r._content = json.dumps({'tree': [
                {'path': "malware/day 1.zip", 'type': "blob", 'sha': self.sha, 'size': len(self.zip)},
                {'path': "md5/day 1.txt", 'type': "blob", 'sha': "2", 'size': 33}]}).encode()
            return r
        self.assertEqual(url, "https://raw.githubusercontent.com/VirusSign/malware-samples/HEAD/malware/day%201.zip")
        self.assertEqual(headers['Cache-Control'], "no-store")
        start, end = map(int, headers['Range'].removeprefix("bytes=").split("-"))
        r._content = self.zip
        if self.ranges:
            r.status_code, r._content = 206, self.zip[start:end+1]
            self.read += len(r._content)
        return r

    def test_download(self):
        with mock.patch("requests.get", side_effect=self._get):
            for h, data in zip(HASHES, SAMPLES):
                VirusSign(output_dir=self.tmp).get_file_by_hash(h)
                with open(os.path.join(self.tmp, h), 'rb') as f:
                    self.assertEqual(f.read(), data)
            self.assertRaises(HashNotFoundError, VirusSign().get_file_by_hash, "0" * 32)
            self.assertRaises(ValueError, VirusSign().get_file_by_hash, "0" * 64)

    def test_feed(self):
        with open(conf := os.path.join(self.tmp, "malsearch.conf"), 'w') as f:
            f.write("[API keys]\nvirussign =\n")
        with mock.patch("requests.get", side_effect=self._get):
            self.assertEqual(sorted(get_samples_feed(config=conf)), sorted(HASHES))
            # the archive was listed without being downloaded entirely
            self.assertLess(self.read, len(ZIP))
            # it is only indexed again when it changes
            read, VirusSign._samples = self.read, None
            self.assertEqual(sorted(get_samples_feed(config=conf)), sorted(HASHES))
            self.assertEqual(self.read, read)
            self.sha, self.zip, VirusSign._samples = "3", _zip({HASHES[0]: SAMPLES[0]}), None
            self.assertEqual(list(get_samples_feed(config=conf)), HASHES[:1])

    def test_no_range_support(self):
        self.ranges = False
        with mock.patch("requests.get", side_effect=self._get):
            self.assertRaises(HashNotFoundError, VirusSign().get_file_by_hash, HASHES[0])

