#!/usr/bin/python
# -*- coding: UTF-8 -*-
import datetime as dt
import hashlib
import os
import sys
from configparser import ConfigParser
from tempfile import TemporaryDirectory
from unittest import mock, TestCase

from malsearch import *
from malsearch.__init__ import _valid_conf, _valid_hash_file
from malsearch.clients.__common__ import API


CONF = """[API keys]
VirusTotal = 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08
[Disabled]
VirusTotal = Bad API key
"""
HASH = "098f6bcd4621d373cade4e832627b4f6"
DATA = b"MZ fake sample"
SHA256 = hashlib.sha256(DATA).hexdigest()


def _fake_download(self, hash):
    self.hash, self.content = hash, DATA
    self._save()


class TestInit(TestCase):
    def setUp(self):
        API._disabled.clear()
        self._tmp = TemporaryDirectory()
        self.tmp = self._tmp.name
        self.conf = os.path.join(self.tmp, "malsearch.conf")
        self._write(CONF)

    def tearDown(self):
        self._tmp.cleanup()

    def _write(self, content):
        with open(self.conf, 'w') as f:
            f.write(content)

    def _read(self):
        c = ConfigParser()
        c.read(self.conf)
        return c

    def test_config(self):
        self.assertRaises(ValueError, _valid_conf, os.path.join(self.tmp, "does_not_exist"))
        self.assertEqual(_valid_conf(self.conf).path, self.conf)
        self._write("not an INI file")
        self.assertRaises(ValueError, _valid_conf, self.conf)

    def test_hash_file(self):
        p = os.path.join(self.tmp, "hashes.txt")
        self.assertRaises(ValueError, _valid_hash_file, p)
        with open(p, 'w') as f:
            f.write(f"{HASH.upper()}\n{SHA256}\n")
        self.assertEqual(_valid_hash_file(p), [HASH, SHA256])
        with open(p, 'a') as f:
            f.write("bad\n")
        self.assertRaises(ValueError, _valid_hash_file, p)

    def test_download(self):
        with self.assertLogs("malsearch", "ERROR"):
            self.assertIsNone(download_sample(HASH))
        # the only client is disabled until its entry is removed
        with self.assertLogs("malsearch", "WARNING") as logs:
            self.assertIsNone(download_sample(HASH, config=self.conf))
        self.assertIn("WARNING:malsearch:virustotal is disabled", logs.output)
        self.assertIsNone(download_samples())

    def test_download_found(self):
        self._write("[API keys]\nmalshare = key\nmalwarebazaar = key\n")
        with mock.patch.object(MalShare, "get_file_by_hash", side_effect=HashNotFoundError(SHA256, "MalShare")), \
             mock.patch.object(MalwareBazaar, "get_file_by_hash", _fake_download), \
             self.assertLogs("malsearch", "INFO") as logs:
            c = download_sample(SHA256, config=self.conf, output_dir=self.tmp)
        self.assertIsInstance(c, MalwareBazaar)
        self.assertIn(f"INFO:malsearch:found {SHA256} on MalwareBazaar !", logs.output)
        # already downloaded
        with mock.patch.object(MalwareBazaar, "get_file_by_hash") as get, self.assertLogs("malsearch", "INFO") as logs:
            self.assertIsNone(download_sample(SHA256, config=self.conf, output_dir=self.tmp))
        get.assert_not_called()
        self.assertIn("already exists", logs.output[-1])
        # unless overwriting
        with mock.patch.object(MalwareBazaar, "get_file_by_hash", _fake_download):
            self.assertIsNotNone(download_sample(SHA256, config=self.conf, output_dir=self.tmp, overwrite=True))

    def test_download_errors(self):
        # every kind of failure is caught so that the next client is tried
        self._write("[API keys]\nmaldatabase = key\nmalpedia = key\nmalshare = key\nmalwarebazaar = key\n"
                    "virusshare = key\n")
        with mock.patch.object(Malpedia, "get_file_by_hash", side_effect=AttributeError("no content")), \
             mock.patch.object(MalShare, "get_file_by_hash", side_effect=ServiceUnavailable("MalShare")), \
             mock.patch.object(MalwareBazaar, "get_file_by_hash", side_effect=RuntimeError("unexpected")), \
             mock.patch.object(VirusShare, "get_file_by_hash", _fake_download), \
             self.assertLogs("malsearch", "DEBUG") as logs:
            self.assertIsInstance(download_sample(SHA256, config=self.conf, output_dir=self.tmp), VirusShare)
        log = "\n".join(logs.output)
        self.assertIn("MalShare seems to be currently unavailable", log)
        self.assertIn("unexpected", log)
        # Maldatabase has no get_file_by_hash, hence it is not even tried
        self.assertNotIn("trying maldatabase", log)

    def test_download_mismatch(self):
        # a client serving content that does not match the hash is skipped, with a warning, and nothing is saved
        self._write("[API keys]\nmalshare = key\nmalwarebazaar = key\n")
        def _bad_download(self, hash):
            self.hash, self.content = hash, b"not the sample"
            self._save()
        with mock.patch.object(MalShare, "get_file_by_hash", _bad_download), \
             mock.patch.object(MalwareBazaar, "get_file_by_hash", _bad_download), \
             self.assertLogs("malsearch", "WARNING") as logs:
            self.assertIsNone(download_sample(SHA256, config=self.conf, output_dir=self.tmp))
        self.assertEqual(sum("does not match" in l for l in logs.output), 2)
        self.assertFalse(os.path.exists(os.path.join(self.tmp, SHA256)))
        # the next client is tried
        with mock.patch.object(MalShare, "get_file_by_hash", _bad_download), \
             mock.patch.object(MalwareBazaar, "get_file_by_hash", _fake_download):
            self.assertIsInstance(download_sample(SHA256, config=self.conf, output_dir=self.tmp), MalwareBazaar)
        # unless the hash check is disabled
        with mock.patch.object(MalShare, "get_file_by_hash", _bad_download), \
             mock.patch.object(MalwareBazaar, "get_file_by_hash", _fake_download):
            c = download_sample(SHA256, config=self.conf, output_dir=self.tmp, overwrite=True, check_hash=False)
        self.assertIsInstance(c, MalShare)
        with open(os.path.join(self.tmp, SHA256), 'rb') as f:
            self.assertEqual(f.read(), b"not the sample")

    def test_select_skip(self):
        self._write("[API keys]\nmalshare = key\nmalwarebazaar = key\n")
        with mock.patch.object(MalShare, "get_file_by_hash") as ms, \
             mock.patch.object(MalwareBazaar, "get_file_by_hash") as mb, self.assertLogs("malsearch", "DEBUG") as logs:
            download_sample(SHA256, config=self.conf, output_dir=self.tmp, skip=["malshare"])
            download_sample(SHA256, config=self.conf, output_dir=self.tmp, select=["malshare"])
        self.assertEqual((ms.call_count, mb.call_count), (1, 1))
        self.assertIn("DEBUG:malsearch:malshare skipped", logs.output)
        # a selected client without a key is created so that the user gets warned
        API._missing_key.discard("virustotal")
        with mock.patch("requests.get") as get, self.assertLogs("malsearch", "WARNING") as logs:
            download_sample(SHA256, config=self.conf, output_dir=self.tmp, select=["virustotal"])
        get.assert_not_called()
        self.assertIn("WARNING:malsearch:Did you forget to set up the API key for client 'virustotal' ?", logs.output)

    def test_disabled(self):
        past = f"{dt.datetime.now() - dt.timedelta(minutes=1):%d/%m/%Y %H:%M:%S}"
        future = f"{dt.datetime.now() + dt.timedelta(hours=1):%d/%m/%Y %H:%M:%S}"
        self._write(f"[API keys]\nmalshare = key\nmalwarebazaar = key\nvirusshare = key\n"
                    f"[Disabled]\nmalshare = {past}\nmalwarebazaar = {future}\nvirusshare = until I say so\n")
        os.chmod(self.conf, 0o644)
        with mock.patch.object(MalShare, "get_file_by_hash") as ms, \
             mock.patch.object(MalwareBazaar, "get_file_by_hash") as mb, \
             mock.patch.object(VirusShare, "get_file_by_hash") as vs, self.assertLogs("malsearch", "WARNING") as logs:
            download_sample(SHA256, config=self.conf, output_dir=self.tmp)
        # expired: re-enabled and removed from the configuration file
        self.assertEqual((ms.call_count, mb.call_count, vs.call_count), (1, 0, 0))
        self.assertEqual(list(self._read()['Disabled']), ["malwarebazaar", "virusshare"])
        if sys.platform != "win32":
            self.assertEqual(os.stat(self.conf).st_mode & 0o777, 0o600)
        self.assertIn(f"WARNING:malsearch:malwarebazaar is disabled until {future}", logs.output)
        self.assertIn("WARNING:malsearch:virusshare is disabled", logs.output)

    def test_download_samples(self):
        self._write("[API keys]\nmalwarebazaar = key\n")
        hashes = [hashlib.sha256(str(i).encode()).hexdigest() for i in range(4)]
        with mock.patch.object(MalwareBazaar, "get_file_by_hash") as get, self.assertLogs("malsearch", "WARNING"):
            download_samples(hashes[0].upper(), config=self.conf, output_dir=self.tmp)
        get.assert_called_once_with(hashes[0])
        # in parallel, with or without tqdm
        for tqdm in [mock.DEFAULT, None]:
            with mock.patch.dict(sys.modules, {'tqdm': None} if tqdm is None else {}), \
                 mock.patch.object(MalwareBazaar, "get_file_by_hash") as get, self.assertLogs("malsearch", "WARNING"):
                download_samples(*hashes, config=self.conf, output_dir=self.tmp, max_workers=2)
            self.assertEqual(sorted(c.args[0] for c in get.call_args_list), sorted(hashes))

    def test_feed(self):
        self._write("[API keys]\nmaldatabase = key\nmalshare = key\nmalwarebazaar = key\nvirustotal = key\n")
        with mock.patch.object(Maldatabase, "get_malware_feed", side_effect=ServiceUnavailable("Maldatabase")), \
             mock.patch.object(MalShare, "get_malware_feed", side_effect=RuntimeError("unexpected")), \
             mock.patch.object(MalwareBazaar, "get_malware_feed", return_value=iter([SHA256, HASH])), \
             self.assertLogs("malsearch", "DEBUG") as logs:
            self.assertEqual(list(get_samples_feed(config=self.conf)), [SHA256, HASH])
        log = "\n".join(logs.output)
        self.assertIn("Maldatabase seems to be currently unavailable", log)
        self.assertIn("unexpected", log)
        self.assertIn("got 2 hashes", log)
        # VirusTotal has no feed, hence it is not even tried
        self.assertNotIn("trying virustotal", log)

    def test_feed_number(self):
        self._write("[API keys]\nmalshare = key\nmalwarebazaar = key\nurlhaus = key\n")
        h = [hashlib.sha256(str(i).encode()).hexdigest() for i in range(5)]
        def _feeds():
            # MalwareBazaar repeats a hash of MalShare (in uppercase) ; URLhaus comes last
            return mock.patch.object(MalShare, "get_malware_feed", side_effect=lambda: iter(h[:2])), \
                   mock.patch.object(MalwareBazaar, "get_malware_feed",
                                     side_effect=lambda: iter([h[1].upper(), h[2], h[3]])), \
                   mock.patch.object(URLhaus, "get_malware_feed", side_effect=lambda: iter([h[4]]))
        # no limit: distinct hashes of all the feeds
        ms, mb, uh = _feeds()
        with ms, mb, uh, self.assertLogs("malsearch", "INFO") as logs:
            self.assertEqual(list(get_samples_feed(config=self.conf)), h)
        self.assertIn("INFO:malsearch:got 5 hashes", logs.output)
        # the duplicate does not count ; URLhaus is not queried once the limit is reached
        ms, mb, uh = _feeds()
        with ms, mb, uh as get_uh, self.assertLogs("malsearch", "INFO") as logs:
            self.assertEqual(list(get_samples_feed(config=self.conf, n=3)), h[:3])
        get_uh.assert_not_called()
        self.assertIn("INFO:malsearch:got 3 hashes", logs.output)
        # limit reached at the end of a feed
        ms, mb, uh = _feeds()
        with ms, mb as get_mb, uh:
            self.assertEqual(list(get_samples_feed(config=self.conf, n="2")), h[:2])
        get_mb.assert_not_called()
        # fewer hashes than requested
        ms, mb, uh = _feeds()
        with ms, mb, uh:
            self.assertEqual(list(get_samples_feed(config=self.conf, n=100)), h)
        for n in [0, -1, "x", 1.5j]:
            self.assertRaises(ValueError, list, get_samples_feed(config=self.conf, n=n))

    def test_feed_number_formats(self):
        # the limit applies to the entries kept by the file format filter
        self._write("[API keys]\nmalwarebazaar = key\n")
        samples = [{'sha256_hash': hashlib.sha256(str(i).encode()).hexdigest(), 'file_type': t}
                   for i, t in enumerate(["elf", "exe", "zip", "dll", "exe"])]
        r = mock.Mock(status_code=200, content=b"", headers={})
        r.json.return_value = {'query_status': "ok", 'data': samples}
        with mock.patch("requests.post", return_value=r):
            self.assertEqual(list(get_samples_feed(config=self.conf, formats=["pe"], n=2)),
                             [samples[1]['sha256_hash'], samples[3]['sha256_hash']])

    def test_feed_formats(self):
        self._write("[API keys]\nmalwarefeed = key\nmalwarebazaar = key\n")
        with mock.patch.object(MalwareFeed, "get_malware_feed") as md, \
             mock.patch.object(MalwareBazaar, "get_malware_feed", return_value=iter([SHA256])) as mb, \
             self.assertLogs("malsearch", "WARNING") as logs:
            self.assertEqual(list(get_samples_feed(config=self.conf, formats=["pe", "PDF"])), [SHA256])
        md.assert_not_called()
        mb.assert_called_once()
        self.assertIn("WARNING:malsearch:malwarefeed skipped (its feed cannot be filtered on pe, pdf)", logs.output)
        self.assertRaises(ValueError, list, get_samples_feed(config=self.conf, formats=["bad"]))
        for n in [-1, "x"]:
            self.assertRaises(ValueError, get_samples_feed, config=self.conf, formats=["pe"], max_lookups=n)

    def test_no_client(self):
        self._write("[API keys]\n")
        with self.assertLogs("malsearch", "WARNING") as logs:
            self.assertIsNone(download_sample(SHA256, config=self.conf, output_dir=self.tmp))
        self.assertIn("WARNING:malsearch:no download client available/enabled", logs.output)
