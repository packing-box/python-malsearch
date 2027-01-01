#!/usr/bin/python
# -*- coding: UTF-8 -*-
import hashlib
import json
import os
from requests import Response
from tempfile import TemporaryDirectory
from unittest import mock, TestCase

from malsearch import get_samples_feed, InQuest
from malsearch.clients.__common__ import API


TREE = "https://api.github.com/repos/InQuest/malware-samples/git/trees/HEAD"
RAW = "https://raw.githubusercontent.com/InQuest/malware-samples/HEAD"
DATA, DOC, MACRO = b"MZ fake sample", b"fake document", b"fake macro"
HASH, HDOC, MD5 = hashlib.sha256(DATA).hexdigest(), hashlib.sha256(DOC).hexdigest(), hashlib.md5(DATA).hexdigest()
FILES = {f"2018 Report/{HASH}": DATA, f"2018 Report/{HDOC}.macro": MACRO, f"2018 Report/{HDOC}.document": DOC,
         f"2018 Report/{MD5}": DATA, f"2018 Report/{'0' * 64}.report": b"report", "2018 Report/README.md": b"readme"}


def _response(content=b"", status=200, reason="OK"):
    r = Response()
    r.status_code, r._content, r.reason = status, content, reason
    return r


def _get(url, **kwargs):
    if url == TREE:
        return _response(json.dumps({'tree': [{'path': "2018 Report", 'type': "tree"}] +
                                             [{'path': p, 'type': "blob"} for p in FILES]}).encode())
    if (p := url.removeprefix(f"{RAW}/").replace("%20", " ")) in FILES:
        return _response(FILES[p])
    return _response(b"404: Not Found", 404, "Not Found")


class TestInQuest(TestCase):
    def setUp(self):
        API._disabled.clear()
        InQuest._paths = None
        self.addCleanup(setattr, InQuest, "_paths", None)
        self._tmp = TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = self._tmp.name

    def _read(self, h):
        with open(os.path.join(self.tmp, h), 'rb') as f:
            return f.read()

    def test_download(self):
        with mock.patch("requests.get", side_effect=_get) as get:
            for h, data in [(HASH, DATA), (MD5, DATA), (HDOC, DOC)]:
                InQuest(output_dir=self.tmp).get_file_by_hash(h.upper())
                self.assertEqual(self._read(h), data)
            self.assertRaises(HashNotFoundError, InQuest().get_file_by_hash, "0" * 64)
        # the index is built only once
        self.assertEqual([c.args[0] for c in get.call_args_list].count(TREE), 1)

    def test_mismatch(self):
        with mock.patch.dict(FILES, {f"2018 Report/{HASH}": b"tampered"}), \
             mock.patch("requests.get", side_effect=_get):
            self.assertRaises(HashMismatchError, InQuest(output_dir=self.tmp).get_file_by_hash, HASH)
        self.assertEqual(os.listdir(self.tmp), [])

    def test_feed(self):
        with open(conf := os.path.join(self.tmp, "malsearch.conf"), 'w') as f:
            f.write("[API keys]\ninquest =\n")
        with mock.patch("requests.get", side_effect=_get):
            self.assertEqual(sorted(get_samples_feed(config=conf)), sorted([HASH, HDOC, MD5]))

    def test_unavailable(self):
        with mock.patch("requests.get", return_value=_response(b"", 403, "rate limit exceeded")):
            self.assertRaises(ServiceUnavailable, InQuest().get_file_by_hash, HASH)

