#!/usr/bin/python
# -*- coding: UTF-8 -*-
import logging
import os
import subprocess
import sys
from configparser import ConfigParser
from tempfile import TemporaryDirectory
from unittest import mock, TestCase

from malsearch.__main__ import main


HASHES = ["098f6bcd4621d373cade4e832627b4f6", "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"]


class TestAddKey(TestCase):
    def setUp(self):
        self._tmp = TemporaryDirectory()
        self.tmp = self._tmp.name
        self.conf = os.path.join(self.tmp, "malsearch.conf")

    def tearDown(self):
        self._tmp.cleanup()

    def _add_key(self, *args, key="s3cr%t", answers=()):
        with mock.patch("sys.argv", ["malsearch", "add-key", *args, "-c", self.conf]), \
             mock.patch("getpass.getpass", side_effect=[key]) as getpass, \
             mock.patch("builtins.input", side_effect=answers), mock.patch("sys.stderr"), \
             mock.patch("builtins.print") as output:
            try:
                main()
            finally:
                self.assertNotIn("s3cr%t", str(output.call_args_list))
        return getpass

    def _read(self):
        c = ConfigParser()
        c.read(self.conf)
        return c

    def _write(self, content):
        with open(self.conf, 'w') as f:
            f.write(content)
        os.chmod(self.conf, 0o644)

    def test_new_file(self):
        self._add_key("VirusTotal").assert_called_once()
        self.assertEqual(self._read()['API keys']['virustotal'], "s3cr%t")
        self.assertEqual(os.stat(self.conf).st_mode & 0o777, 0o600)

    def test_existing_file(self):
        self._write("[API keys]\nmalshare = a%%b\nvirustotal = old\n[Disabled]\n"
                    "virustotal = 31/12/2099 00:00:00\nmalshare = 31/12/2099 00:00:00\n")
        self._add_key("virustotal", answers=["y"])
        c = self._read()
        self.assertEqual(dict(c['API keys']), {'malshare': "a%b", 'virustotal': "s3cr%t"})
        # only the client with a new key is enabled again
        self.assertEqual(list(c['Disabled']), ["malshare"])
        self.assertEqual(os.stat(self.conf).st_mode & 0o777, 0o600)

    def test_disabled_by_user(self):
        self._write("[Disabled]\nvirustotal = off\n")
        self._add_key("virustotal")
        self.assertEqual(self._read()['Disabled']['virustotal'], "off")

    def test_nothing_changed(self):
        self._write(content := "[API keys]\nvirustotal = old\n")
        for kwargs in [{'answers': ["n"]}, {'answers': [""]}, {'answers': ["y"], 'key': " "},
                       {'answers': KeyboardInterrupt}, {'answers': ["y"], 'key': KeyboardInterrupt}]:
            self.assertRaises(SystemExit, self._add_key, "virustotal", **kwargs)
            with open(self.conf) as f:
                self.assertEqual(f.read(), content)

    def test_no_key_needed(self):
        self._add_key("thezoo").assert_not_called()
        self.assertEqual(self._read()['API keys']['thezoo'], "")

    def test_ask_client(self):
        self._add_key(answers=["MalShare "])
        self.assertEqual(self._read()['API keys']['malshare'], "s3cr%t")
        self.assertRaises(SystemExit, self._add_key, answers=["unknown"])

    def test_invalid(self):
        self.assertRaises(SystemExit, self._add_key, "unknown")
        self.assertFalse(os.path.exists(self.conf))
        self._write("virustotal = old\n")
        self.assertRaises(SystemExit, self._add_key, "virustotal")
        self.conf = os.path.join(self.tmp, "does-not-exist", "malsearch.conf")
        self.assertRaises(SystemExit, self._add_key, "virustotal")

    def test_shell_completion(self):
        for line, expected in [("malsearch add-", ["add-key "]),
                               ("malsearch add-key virus", ["virusshare", "virussign", "virustotal"]),
                               ("malsearch --select virus", ["virusshare", "virussign", "virustotal"]),
                               ("malsearch -m --format el", ["elf "]), ("malsearch add-key x", [])]:
            out = os.path.join(self.tmp, "completions")
            env = {'_ARGCOMPLETE': "1", '_ARGCOMPLETE_IFS': "\n", '_ARGCOMPLETE_STDOUT_FILENAME': out,
                   'COMP_LINE': line, 'COMP_POINT': str(len(line)), 'COMP_TYPE': "9",
                   'PYTHONPATH': os.pathsep.join(filter(None, sys.path))}
            # argcomplete uses its own file descriptors and exits with os._exit, hence the separate process
            subprocess.run([sys.executable, "-c", "from malsearch.__main__ import main; main()"], check=True,
                           env=dict(os.environ, **env), stderr=subprocess.DEVNULL)
            with open(out) as f:
                self.assertEqual(sorted(filter(None, f.read().split("\n"))), expected)


class TestMain(TestCase):
    def setUp(self):
        self._tmp = TemporaryDirectory()
        self.tmp = self._tmp.name
        self.conf = os.path.join(self.tmp, "malsearch.conf")
        with open(self.conf, 'w') as f:
            f.write("[API keys]\nmalwarebazaar = key\n")
        self.out = os.path.join(self.tmp, "samples")

    def tearDown(self):
        self._tmp.cleanup()

    def _main(self, *args, cache=False):
        argv = ["malsearch", *args, "-c", self.conf, "-o", self.out] + [[], ["--disable-cache"]][not cache]
        # main() imports these from malsearch.__init__ at call time
        with mock.patch("sys.argv", argv), mock.patch("malsearch.__init__.download_samples") as download, \
             mock.patch("malsearch.__init__.get_samples_feed", return_value=iter([HASHES[1] + "\n"])) as feed, \
             mock.patch("requests_cache.install_cache") as cache:
            main()
        return download, feed, cache

    def test_hashes(self):
        download, feed, cache = self._main(HASHES[0].upper(), HASHES[1], "--select", "malwarebazaar")
        self.assertTrue(os.path.isdir(self.out))
        feed.assert_not_called()
        cache.assert_not_called()
        args, kwargs = download.call_args
        self.assertEqual(args, (HASHES[0], HASHES[1]))
        self.assertEqual(kwargs['select'], ["malwarebazaar"])
        self.assertEqual(kwargs['output_dir'], self.out)
        self.assertEqual(kwargs['config'].path, self.conf)
        self.assertTrue(kwargs['check_hash'])
        download, _, _ = self._main(HASHES[0], "--no-check-hash")
        self.assertFalse(download.call_args.kwargs['check_hash'])

    def test_hash_file_and_feed(self):
        p = os.path.join(self.tmp, "hashes.txt")
        with open(p, 'w') as f:
            f.write(f"{HASHES[0]}\n")
        download, feed, _ = self._main("-f", p, "-m")
        feed.assert_called_once()
        self.assertEqual(download.call_args.args, (HASHES[0], HASHES[1]))
        self.assertIsNone(feed.call_args.kwargs['formats'])
        download, feed, _ = self._main("-m", "--format", "PE", "elf")
        self.assertEqual(feed.call_args.kwargs['formats'], ["pe", "elf"])
        self.assertIsNone(feed.call_args.kwargs['n'])
        self.assertIsNone(feed.call_args.kwargs['max_lookups'])
        download, feed, _ = self._main("-m", "--format", "pe", "--max-lookups", "0")
        self.assertEqual(feed.call_args.kwargs['max_lookups'], 0)
        download, feed, _ = self._main("-m", "-n", "10")
        self.assertEqual(feed.call_args.kwargs['n'], 10)
        # only for feeds
        with self.assertLogs("malsearch", "WARNING") as logs:
            self._main(HASHES[0], "--format", "pe", "--number", "5", "--max-lookups", "0")
        self.assertIn("WARNING:malsearch:--format only applies to malware feeds (-m)", logs.output)
        self.assertIn("WARNING:malsearch:-n/--number only applies to malware feeds (-m)", logs.output)
        self.assertIn("WARNING:malsearch:--max-lookups only applies to malware feeds (-m)", logs.output)

    def test_nothing_to_download(self):
        with self.assertLogs("malsearch", "WARNING") as logs:
            download, _, _ = self._main()
        download.assert_not_called()
        self.assertEqual(logs.output, ["WARNING:malsearch:nothing to download"])

    def test_invalid_arguments_number(self):
        for args in [["-n", "0"], ["-n", "-3"], ["-n", "x"], ["--max-lookups", "-1"], ["--max-lookups", "x"]]:
            with mock.patch("sys.argv", ["malsearch", "-m", *args]), mock.patch("sys.stderr"), \
                 self.assertRaises(SystemExit):
                main()

    def test_invalid_arguments(self):
        for args in [["bad-hash"], ["-c", os.path.join(self.tmp, "does-not-exist")], ["-f", "does-not-exist"]]:
            with mock.patch("sys.argv", ["malsearch", *args]), mock.patch("sys.stderr"), \
                 self.assertRaises(SystemExit):
                main()

    def test_cache_and_verbose(self):
        _, _, cache = self._main(HASHES[0], "-v", cache=True)
        cache.assert_called_once()
        self.assertEqual(cache.call_args.args, ("malsearch", ))
        # API keys never end up in the cache keys
        self.assertEqual(cache.call_args.kwargs['ignored_parameters'], ['api_key', 'apikey'])
        # third-party loggers would otherwise log request URLs, hence possibly API keys
        for name in ["charset_normalizer", "requests_cache", "urllib3"]:
            self.assertEqual(logging.getLogger(name).level, logging.WARNING)
