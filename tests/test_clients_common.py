#!/usr/bin/python
# -*- coding: UTF-8 -*-
import datetime as dt
import hashlib
import io
import json
import os
import sys
import types
import zipfile
from configparser import ConfigParser
from requests import exceptions, Response
from tempfile import TemporaryDirectory
from unittest import mock, TestCase

from malsearch.clients.__common__ import _cache_file, _filename_hashes, HashMismatchError, HashNotFoundError, ServiceUnavailable, \
                                        _format_tags, _magic_format, _valid_format, _valid_lookups, _hash_type, _server_message, _valid_hash, hashtype, _Base, API, Web


TEST_HASHES = {
    'md5':    "098f6bcd4621d373cade4e832627b4f6",
    'sha1':   "a94a8fe5ccb19ba61c4c0873d391e987982fbbd3",
    'sha224': "90a3ed9e32b2aaf4c61c410eb925426119e1a9dc53d4286ade99a809",
    'sha256': "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
    'sha384': "768412320f7b0aa5812fce428dc4706b3cae50e02a64caa16a782249bfe8efc4b7ef1ccb126255d196047dfedf17a0a9",
    'sha512': "ee26b0dd4af7e749aa1a8ee3c10ae9923f618980772e473f8819a5d4940e0db27ac185f8a0e1d5f84f88bc887fd67b143732c304cc5fa9ad8e6f57f50028a8ff",
}
API_KEY = "s3cr3t-k3y"
DATA = b"MZ fake sample"
HASH = hashlib.sha256(DATA).hexdigest()


class DummyClient(_Base):
    pass


class DummyAPI(API):
    url = "https://api.example.com"
    _api_key_header = "X-Key"
    _headers = {'Accept': "application/json"}

    @hashtype("sha256")
    def get_file_by_hash(self, hash):
        self._get(f"files/{hash}")._save()


def _response(content=b"", status=200, reason="OK", headers=None):
    r = Response()
    r.status_code, r._content, r.reason = status, content, reason
    r.headers.update(headers or {})
    return r


def _json(data, status=200, reason="OK"):
    return _response(json.dumps(data).encode(), status, reason)


def _zip(*files, password=None):
    from pyzipper import AESZipFile, WZ_AES
    buffer = io.BytesIO()
    if password:
        with AESZipFile(buffer, 'w', encryption=WZ_AES) as z:
            z.setpassword(password)
            for name, data in files:
                z.writestr(name, data)
    else:
        with zipfile.ZipFile(buffer, 'w') as z:
            for name, data in files:
                z.writestr(name, data)
    return buffer.getvalue()


class TestHashes(TestCase):
    def test_hash_functions(self):
        @hashtype("sha1", "sha256")
        def test_func(hash):
            pass
        self.assertRaises(ValueError, _valid_hash, "bad")
        for htype, h in TEST_HASHES.items():
            self.assertEqual(_valid_hash(h), h.lower())
            self.assertEqual(_valid_hash(h.upper()), h)
            self.assertEqual(_hash_type(h), htype)
        self.assertIsNone(_hash_type("bad"))
        self.assertRaises(ValueError, test_func, "bad")
        self.assertIsNone(test_func(TEST_HASHES['sha1']))
        self.assertRaises(ValueError, test_func, TEST_HASHES['md5'])
        self.assertIsNone(test_func(TEST_HASHES['sha256']))

    def test_hash_anchoring(self):
        # a longer hexadecimal string must not be accepted as a shorter hash type
        for h in ["0" * 33, "0" * 63, "0" * 65, "0" * 129, TEST_HASHES['md5'] + "z"]:
            self.assertRaises(ValueError, _valid_hash, h)
        self.assertRaises(ValueError, _valid_hash, TEST_HASHES['sha256'], "md5")

    def test_hashtype_on_method(self):
        c = DummyAPI(api_key=API_KEY)
        hashtype("sha256")(lambda self, hash: None)(c, HASH)
        self.assertEqual(c.hash, HASH)


class TestFormats(TestCase):
    def test_format_tags(self):
        # file types, MIME types, libmagic descriptions and lists of tags
        self.assertEqual(_format_tags("exe"), {"exe", "pe"})
        self.assertEqual(_format_tags("dll", "application/x-dosexec"), {"dll", "application/x-dosexec", "pe"})
        self.assertIn("pe", _format_tags("PE32+ executable (DLL) (GUI) x86-64, for MS Windows"))
        self.assertIn("elf", _format_tags("ELF 64-bit LSB executable, x86-64"))
        self.assertIn("macho", _format_tags("Mach-O 64-bit x86_64 executable"))
        self.assertIn("pdf", _format_tags("PDF document, version 1.4"))
        self.assertIn("archive", _format_tags("Zip archive data, at least v2.0 to extract"))
        self.assertIn("office", _format_tags("EXE", ["docx"]))
        self.assertIn("pe", _format_tags(None, ["peexe", "64bits"]))
        # unknown format
        for values in [(), (None, ), ("", "unknown"), ([], ), (123, )]:
            self.assertEqual(_format_tags(*values), set())

    def test_valid_format(self):
        self.assertEqual(_valid_format("PE"), "pe")
        self.assertEqual(_valid_format(" Elf "), "elf")
        # only the normalized file formats, not the values of the services
        for fmt in ["dll", "exe", "executable", "PE32"]:
            self.assertRaises(ValueError, _valid_format, fmt)

    def test_format_map(self):
        class Typed(_Base):
            _format_map = {'pe': ["exe", "dll"], 'office': ["doc", "dll"]}
        self.assertTrue(Typed()._feed_supports(["elf", "PE"]))
        self.assertFalse(Typed()._feed_supports(["elf"]))
        self.assertFalse(DummyClient()._feed_supports(["pe"]))
        self.assertRaises(ValueError, Typed()._feed_supports, ["dll"])
        # values in the order of the formats, without duplicates nor unmapped formats
        self.assertEqual(Typed(formats=["office", "elf", "pe"])._format_values(), ["doc", "dll", "exe"])
        self.assertEqual(Typed()._format_values(), [])

    def test_filter_feed(self):
        entries = [("1", "exe"), ("2", "elf"), ("3", "dll", "application/x-dosexec"), ("4", None), ("5", "unknown")]
        self.assertEqual(list(DummyClient()._filter_feed(entries)), ["1", "2", "3", "4", "5"])
        with self.assertLogs("malsearch", "WARNING") as logs:
            self.assertEqual(list(DummyClient(formats=["PE"])._filter_feed(entries)), ["1", "3"])
        self.assertEqual(logs.output, ["WARNING:malsearch:dummyclient: left out 2 feed entries without file format"])
        with self.assertLogs("malsearch", "WARNING"):
            self.assertEqual(list(DummyClient(formats=["elf", "pdf"])._filter_feed(entries)), ["2"])
        with self.assertNoLogs("malsearch", "WARNING"):
            self.assertEqual(list(DummyClient(formats=["pe"])._filter_feed(entries[:3])), ["1", "3"])
        self.assertRaises(ValueError, list, DummyClient(formats=["bad"])._filter_feed(entries))

    def test_lookup_format(self):
        class Lookup(_Base):
            def _lookup_format(self, h):
                self.calls.append(h)
                if h == "missing":
                    raise HashNotFoundError(h, "Lookup")
                if h == "down":
                    raise ServiceUnavailable("Lookup", "rate limit")
                return {"a": ("exe", ), "b": ("elf", ), "c": (None, )}.get(h, ("dll", ))
        self.assertTrue(Lookup()._feed_supports(["apk"]))
        entries = [("1", "exe"), ("a", None), ("b", ), ("c", ), ("missing", ), ("d", )]
        # only the entries without file type values are looked up, and only when filtering
        client = Lookup(formats=["pe"])
        client.calls = []
        with self.assertLogs("malsearch", "WARNING") as logs:
            self.assertEqual(list(client._filter_feed(entries)), ["1", "a", "d"])
        self.assertEqual(client.calls, ["a", "b", "c", "missing", "d"])
        self.assertEqual(logs.output, ["WARNING:malsearch:lookup: left out 2 feed entries without file format"])
        client = Lookup()
        client.calls = []
        self.assertEqual(len(list(client._filter_feed(entries))), 6)
        self.assertEqual(client.calls, [])
        # capped number of lookups
        client = Lookup(formats=["pe"], max_lookups=1)
        client.calls = []
        with self.assertLogs("malsearch", "WARNING") as logs:
            self.assertEqual(list(client._filter_feed(entries)), ["1", "a"])
        self.assertEqual(client.calls, ["a"])
        self.assertEqual(logs.output, ["WARNING:malsearch:lookup: left out 4 feed entries without file format (file "
                                       "format lookups limited to 1)"])
        # no more lookups once the service is unavailable
        client = Lookup(formats=["pe"])
        client.calls = []
        with self.assertLogs("malsearch", "WARNING"):
            self.assertEqual(list(client._filter_feed([("down", ), ("a", ), ("1", "exe")])), ["1"])
        self.assertEqual(client.calls, ["down"])
        # default and invalid maximum numbers of lookups
        self.assertEqual(Lookup()._max_lookups, 100)
        self.assertEqual(Lookup(max_lookups=None)._max_lookups, 100)
        self.assertEqual(Lookup(max_lookups="0")._max_lookups, 0)
        for n in [-1, "x", 1.5j]:
            self.assertRaises(ValueError, _valid_lookups, n)

    def test_magic_format(self):
        def _zip(*names):
            with io.BytesIO() as buffer:
                with zipfile.ZipFile(buffer, 'w') as z:
                    for n in names:
                        z.writestr(n, b"x")
                return buffer.getvalue()
        ole = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\x00" * 64
        lnk = b"L\x00\x00\x00" + bytes.fromhex("0114020000000000c000000000000046") + b"\x00" * 56
        for data, fmt in [
            (b"MZ\x90\x00", "pe"), (b"\x7fELF\x02\x01", "elf"), (b"\xcf\xfa\xed\xfe\x07", "macho"),
            (b"\xca\xfe\xba\xbe\x00\x00\x00\x02", "macho"), (b"\xca\xfe\xba\xbe\x00\x00\x00\x34", "jar"),
            (b"dex\n035\x00", "dex"), (b"%PDF-1.7", "pdf"), (b"junk\n%PDF-1.4", "pdf"), (b"{\\rtf1\\ansi", "office"),
            (ole + "WordDocument".encode("utf-16-le"), "office"), (ole, None),
            (_zip("AndroidManifest.xml", "classes.dex"), "apk"), (_zip("[Content_Types].xml", "word/document.xml"), "office"),
            (_zip("META-INF/MANIFEST.MF", "a/B.class"), "jar"), (_zip("readme.txt"), "archive"),
            (b"PK\x03\x04truncated", "archive"), (lnk, "lnk"), (b"Rar!\x1a\x07\x01\x00", "archive"),
            (b"\x1f\x8b\x08\x00", "archive"), (b"\x00" * 257 + b"ustar\x00", "archive"),
            (b"#!/bin/sh\n", "script"), (b"\xef\xbb\xbf\n <!DOCTYPE html><html>", "html"), (b"<HTML>", "html"),
            (b"plain text", None), (b"M", None), (b"", None), (None, None)]:
            self.assertEqual(_magic_format(data), fmt, data)


class TestServerMessage(TestCase):
    def test_messages(self):
        for data, msg in [({'errors': [{'code': 4, 'message': "Invalid API key"}]}, "Invalid API key"),
                          ({'error': {'code': 401000, 'messages': ["Unauthorized"]}}, "Unauthorized"),
                          ({'error': "invalid_header", 'description': "Unable to parse"}, "Unable to parse"),
                          ({'detail': "Invalid token."}, "Invalid token."),
                          ({'query_status': "unknown_auth_key"}, "unknown_auth_key"),
                          ({'error': {'messages': []}, 'message': "fallback"}, None),
                          ({'code': 4}, None), ([1, 2], None)]:
            self.assertEqual(_server_message(_json(data)), msg)
        self.assertIsNone(_server_message(_response(b"not JSON")))


class TestBase(TestCase):
    def setUp(self):
        self._tmp = TemporaryDirectory()
        self.tmp = self._tmp.name
        self.file = os.path.join(self.tmp, "tmp-file")

    def tearDown(self):
        self._tmp.cleanup()

    def test_base_client_class(self):
        c = DummyClient(test="ok")
        self.assertEqual(c.name, "dummyclient")
        self.assertEqual(getattr(c, "_test", None), "ok")
        self.assertTrue(c.enabled)
        c.content = b"dGVzdA"                     # will fail with logging message
        self.assertIsNotNone(c._decode("base64"))
        c.content = "dGVzdA=="                    # will succeed (str content is encoded first)
        self.assertIsNotNone(c._decode("base64"))
        self.assertEqual(c.content, b"test")
        with self.assertLogs("malsearch", "ERROR"):
            self.assertIsNotNone(c._unzip())      # not an archive
        self.assertIsNotNone(c._save(self.file))  # will succeed
        with open(self.file, 'rb') as f:
            self.assertEqual(f.read(), b"test")
        delattr(c, "content")
        self.assertIsNotNone(c._save(self.file))  # no content, silently (not in error mode)
        self.assertIsNotNone(c._unzip())          # idem
        c._error = True
        with self.assertLogs("malsearch", "ERROR"):
            c._save(self.file)
        with self.assertLogs("malsearch", "ERROR"):
            c._unzip()

    def test_decode_failure(self):
        c = DummyClient()
        c.content = 123
        with self.assertLogs("malsearch", "ERROR"):
            c._decode("base64")
        self.assertEqual(c.content, 123)

    def test_save(self):
        c = DummyClient(output_dir=self.tmp)
        c.hash, c.content = HASH, DATA
        with self.assertNoLogs("malsearch", "WARNING"):
            c._save()
        # mismatching content: not saved, content dropped and error raised
        os.remove(os.path.join(self.tmp, HASH))
        c.content = b"other"
        with self.assertRaises(HashMismatchError) as e:
            c._save()
        self.assertIn(f"does not match {HASH}", str(e.exception))
        self.assertFalse(hasattr(c, "content"))
        self.assertFalse(os.path.exists(os.path.join(self.tmp, HASH)))
        # a filename that is a hash is checked against this hash (e.g. unpacked files)
        c.content = b"other"
        self.assertRaises(HashMismatchError, c._save, HASH.upper())
        c.content = DATA
        self.assertIsNotNone(c._save(HASH.upper()))
        # no hash check
        c._check_hash = False
        c.content = b"other"
        with self.assertNoLogs("malsearch", "WARNING"):
            c._save()
        with open(os.path.join(self.tmp, HASH), 'rb') as f:
            self.assertEqual(f.read(), b"other")
        # former name of the option
        self.assertFalse(DummyClient(postcheck=False)._check_hash)
        self.assertTrue(DummyClient()._check_hash)
        # unexpected error (output directory does not exist)
        c._output_dir = os.path.join(self.tmp, "does-not-exist")
        with self.assertLogs("malsearch", "ERROR"):
            c._save()

    def test_save_permissions(self):
        if sys.platform == "win32":
            self.skipTest("POSIX permissions only")
        c = DummyClient(output_dir=self.tmp)
        c.hash, c.content = HASH, DATA
        path = os.path.join(self.tmp, HASH)
        c._save()
        self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)
        # an existing (executable) sample gets overwritten with restricted permissions
        os.chmod(path, 0o755)
        c._save()
        self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)

    def test_unzip(self):
        c = DummyClient()
        for archive in [_zip(("sample", DATA), ("other", b"other")), _zip(("sample", DATA), password=b"infected")]:
            c.content = archive
            c._unzip(b"infected")
            self.assertEqual(c.content, DATA)

    def test_extract(self):
        c = DummyClient()
        c.hash = HASH
        # the sample itself, not an archive
        c.content = DATA
        self.assertEqual(c._extract(b"infected").content, DATA)
        # the matching file is extracted, whatever its position and protection
        for archive in [_zip(("other", b"other"), ("sample", DATA)), _zip(("sample", DATA), password=b"infected")]:
            c.content = archive
            self.assertEqual(c._extract(b"infected").content, DATA)
        # wrong password or no matching file: the content is left untouched
        for archive in [_zip(("sample", DATA), password=b"other"), _zip(("other", b"other"))]:
            c.content = archive
            self.assertEqual(c._extract(b"infected").content, archive)
        # an archive that is the sample itself (e.g. an APK)
        c.content = apk = _zip(("classes.dex", b"content"))
        c.hash = hashlib.sha256(apk).hexdigest()
        self.assertEqual(c._extract(b"infected").content, apk)
        # not a valid archive
        c.content = b"PK not an archive"
        c.hash = HASH
        self.assertEqual(c._extract().content, b"PK not an archive")

    def test_enabled(self):
        c = DummyClient(config=ConfigParser())
        self.assertTrue(c.enabled)
        c._config.read_string("[Disabled]\nother = x\n")
        self.assertTrue(c.enabled)
        c._config['Disabled']['dummyclient'] = "x"
        self.assertFalse(c.enabled)


class TestAPI(TestCase):
    def setUp(self):
        API._disabled.clear()
        API._missing_key.discard("dummyapi")
        self._tmp = TemporaryDirectory()
        self.tmp = self._tmp.name
        self.conf = ConfigParser()
        self.conf.path = os.path.join(self.tmp, "malsearch.conf")

    def tearDown(self):
        API._disabled.clear()
        self._tmp.cleanup()

    def _client(self, **kwargs):
        return DummyAPI(api_key=API_KEY, output_dir=self.tmp, config=self.conf, **kwargs)

    def test_request(self):
        with mock.patch("requests.get", return_value=_response(DATA)) as get:
            self._client().get_file_by_hash(HASH)
        # the default headers are merged with the API key header
        get.assert_called_once_with(f"https://api.example.com/files/{HASH}", params=None,
                                    headers={'Accept': "application/json", 'X-Key': API_KEY})
        with open(os.path.join(self.tmp, HASH), 'rb') as f:
            self.assertEqual(f.read(), DATA)
        # explicit headers take precedence over the default ones
        with mock.patch("requests.post", return_value=_json({'content': "data"})) as post:
            c = self._client()._post("path", json={'a': 1}, headers={'Accept': "text/plain"})
        post.assert_called_once_with("https://api.example.com/path", data=None, json={'a': 1},
                                     headers={'Accept': "text/plain", 'X-Key': API_KEY})
        # a "content" field of a JSON response becomes the content
        self.assertEqual(c.content, "data")

    def test_missing_key(self):
        c = DummyAPI(output_dir=self.tmp)
        with mock.patch("requests.get") as get, self.assertLogs("malsearch", "WARNING") as logs:
            self.assertRaises(ServiceUnavailable, c.get_file_by_hash, HASH)
            self.assertRaises(ServiceUnavailable, c.get_file_by_hash, HASH)
        get.assert_not_called()
        # warned only once
        self.assertEqual(logs.output, ["WARNING:malsearch:Did you forget to set up the API key for client 'dummyapi' ?"])

    def test_conditions(self):
        c = self._client()
        c._pre_condition = lambda: False
        with mock.patch("requests.get") as get:
            self.assertRaises(HashNotFoundError, c.get_file_by_hash, HASH)
        get.assert_not_called()
        c = self._client()
        c._post_condition = lambda: c.json.get('status') != "not_found"
        with mock.patch("requests.get", return_value=_json({'status': "not_found"})):
            self.assertRaises(HashNotFoundError, c.get_file_by_hash, HASH)
        self.assertFalse(os.path.exists(os.path.join(self.tmp, HASH)))

    def test_stale_json(self):
        c = self._client()
        with mock.patch("requests.get", return_value=_json({'status': "ok"})):
            c._get("path")
        with mock.patch("requests.get", return_value=_response(DATA)):
            c._get("path")
        self.assertFalse(hasattr(c, "json"))

    def test_network_error(self):
        e = exceptions.ConnectionError(f"Max retries exceeded with url: /files?apikey={API_KEY}")
        with mock.patch("requests.get", side_effect=e), self.assertNoLogs("malsearch", "DEBUG"):
            with self.assertRaises(ServiceUnavailable) as ctx:
                self._client().get_file_by_hash(HASH)
        self.assertNotIn(API_KEY, str(ctx.exception))
        self.assertIn("ConnectionError", str(ctx.exception))

    def test_http_errors(self):
        with mock.patch("requests.get", return_value=_response(b"", 404, "Not Found")):
            self.assertRaises(HashNotFoundError, self._client().get_file_by_hash, HASH)
        with mock.patch("requests.get", return_value=_response(b"", 502, "Bad Gateway")):
            with self.assertRaises(ServiceUnavailable) as ctx:
                self._client().get_file_by_hash(HASH)
        self.assertIn("502 - Bad Gateway", str(ctx.exception))
        # other errors are only logged, without the URL
        with mock.patch("requests.get", return_value=_response(b"", 418, "I'm a teapot")), \
             self.assertLogs("malsearch", "ERROR") as logs:
            self._client()._get("path", params={'apikey': API_KEY})
        self.assertEqual(logs.output, ["ERROR:malsearch:dummyapi returned 418 - I'm a teapot"])
        self.assertEqual(API._disabled, {})

    def test_rate_limit(self):
        for headers, seconds in [({'Retry-After': "60"}, 60), ({}, 300), ({'Retry-After': "soon"}, 300)]:
            API._disabled.clear()
            r = _response(b"", 429, "Too Many Requests", headers)
            with open(self.conf.path, 'w') as f:
                self.conf.write(f)
            os.chmod(self.conf.path, 0o644)
            before = dt.datetime.now()
            with mock.patch("requests.get", return_value=r), self.assertLogs("malsearch", "WARNING") as logs:
                self.assertRaises(ServiceUnavailable, self._client().get_file_by_hash, HASH)
            self.assertIn("hit its rate limit or quota (429 - Too Many Requests)", logs.output[0])
            until = API._disabled['dummyapi']
            self.assertTrue(before + dt.timedelta(seconds=seconds) <= until <=
                            dt.datetime.now() + dt.timedelta(seconds=seconds))
            # also recorded in the configuration file
            c = ConfigParser()
            c.read(self.conf.path)
            self.assertEqual(c['Disabled']['dummyapi'], f"{until:%d/%m/%Y %H:%M:%S}")
            # which holds the API keys, hence made private
            if sys.platform != "win32":
                self.assertEqual(os.stat(self.conf.path).st_mode & 0o777, 0o600)
        # a client-specific backoff applies when the service does not tell
        API._disabled.clear()
        c = self._client()
        c.backoff = 10
        with mock.patch("requests.get", return_value=_response(b"", 429, "Too Many Requests")), \
             self.assertLogs("malsearch", "WARNING"):
            self.assertRaises(ServiceUnavailable, c.get_file_by_hash, HASH)
        self.assertLess(API._disabled['dummyapi'], dt.datetime.now() + dt.timedelta(seconds=11))

    def test_invalid_key(self):
        r = _json({'message': "Invalid API key"}, 403, "Forbidden")
        with mock.patch("requests.get", return_value=r) as get, self.assertLogs("malsearch", "WARNING") as logs:
            self.assertRaises(ServiceUnavailable, self._client().get_file_by_hash, HASH)
            # disabled in memory, hence other requests stop without contacting the service nor warning again
            with self.assertRaises(ServiceUnavailable) as ctx:
                self._client().get_file_by_hash(HASH)
        get.assert_called_once()
        self.assertIn("disabled until", str(ctx.exception))
        self.assertEqual(len(logs.output), 1)
        self.assertIn("rejected the API key (403 - Forbidden)", logs.output[0])
        self.assertIn("server said: Invalid API key", logs.output[0])
        # without configuration
        API._disabled.clear()
        with mock.patch("requests.get", return_value=r), self.assertLogs("malsearch", "WARNING"):
            self.assertRaises(ServiceUnavailable, DummyAPI(api_key=API_KEY).get_file_by_hash, HASH)
        self.assertIn("dummyapi", API._disabled)

    def test_no_key_required(self):
        c = DummyAPI(output_dir=self.tmp)
        c._requires_key = False
        with mock.patch("requests.get", return_value=_response(DATA)) as get:
            c.get_file_by_hash(HASH)
        # no API key header
        get.assert_called_once_with(f"https://api.example.com/files/{HASH}", params=None,
                                    headers={'Accept': "application/json"})


class TestWeb(TestCase):
    def test_get(self):
        bs4 = types.ModuleType("bs4")
        bs4.BeautifulSoup = mock.Mock(return_value="soup")
        with mock.patch.dict(sys.modules, {'bs4': bs4}):
            with mock.patch("requests.get", return_value=_response(b"<html></html>")) as get:
                self.assertEqual(Web()._get("https://example.com", params={'q': 1}), "soup")
            get.assert_called_once_with("https://example.com", params={'q': 1}, headers=None)
            bs4.BeautifulSoup.assert_called_once_with(b"<html></html>", "html.parser")
            with mock.patch("requests.get", return_value=_response(b"", 500, "Internal Server Error")):
                self.assertIsNone(Web()._get("https://example.com"))


class TestFunctions(TestCase):
    def test_cache_file(self):
        with mock.patch.dict(sys.modules, {'platformdirs': mock.Mock(user_cache_dir=lambda n: f"/cache/{n}")}):
            self.assertEqual(_cache_file("test.json"), "/cache/malsearch/test.json")
        with mock.patch.dict(sys.modules, {'platformdirs': None}):
            self.assertEqual(_cache_file("test.json"), os.path.expanduser("~/.cache/malsearch/test.json"))

    def test_filename_hashes(self):
        md5, sha256 = "0123456789abcdef" * 2, "0123456789abcdef" * 4
        for name in [md5, md5.upper(), f"virussign.com_{md5}.vir", f"doc-{md5}", f"{md5}_im_sample"]:
            self.assertEqual(_filename_hashes(f"folder/{name}", "md5"), [md5])
        # only the given hash types, in the name of the file only, and no files derived from a sample
        for path in [f"folder/{sha256}", f"{md5}/readme", f"{md5}.report", f"{md5}.macrosheet", "sample.exe"]:
            self.assertEqual(_filename_hashes(path, "md5"), [])
        self.assertEqual(_filename_hashes(f"{sha256}.doc", "md5", "sha256"), [sha256])

