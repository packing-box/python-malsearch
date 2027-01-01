# -*- coding: UTF-8 -*-
import builtins
import io
import logging
import threading


__all__ = ["API", "Web"]

# files of malware repositories that are named after a sample without being that sample
_DERIVED_FILES = (".formatted", ".json", ".macrosheet", ".pcap", ".related", ".report")

# file formats with the values (file types, extensions, first words of libmagic descriptions, MIME types) the services
#  use for them
_FORMATS = {
    'pe':      ["exe", "dll", "sys", "scr", "cpl", "ocx", "drv", "efi", "pe32", "pe32+", "peexe", "pedll",
                "application/x-dosexec", "application/x-msdownload", "application/vnd.microsoft.portable-executable"],
    'elf':     ["so", "application/x-elf", "application/x-executable", "application/x-sharedlib",
                "application/x-pie-executable"],
    'macho':   ["mach-o", "dylib", "application/x-mach-binary"],
    'apk':     ["application/vnd.android.package-archive"],
    'dex':     ["dalvik", "application/x-dex"],
    'jar':     ["class", "java", "application/java-archive", "application/x-java-applet"],
    'msi':     ["application/x-msi"],
    'pdf':     ["application/pdf"],
    'office':  ["doc", "docx", "docm", "dot", "dotm", "xls", "xlsx", "xlsm", "xlsb", "ppt", "pptx", "pptm", "rtf",
                "one", "composite", "application/msword", "application/vnd.ms-excel",
                "application/vnd.ms-powerpoint", "application/vnd.ms-office", "application/rtf", "text/rtf",
                "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                "application/vnd.openxmlformats-officedocument.presentationml.presentation"],
    'script':  ["js", "jse", "vbs", "vbe", "ps1", "bat", "cmd", "sh", "hta", "wsf", "py", "pl", "php",
                "application/javascript", "text/javascript", "text/x-shellscript", "text/x-msdos-batch",
                "text/x-python", "text/x-perl", "text/x-php"],
    'archive': ["zip", "rar", "7z", "gz", "gzip", "tar", "xz", "bz2", "cab", "iso", "img", "ace", "arj", "lzh",
                "application/zip", "application/x-rar", "application/vnd.rar", "application/x-7z-compressed",
                "application/gzip", "application/x-tar", "application/x-xz", "application/x-bzip2",
                "application/vnd.ms-cab-compressed", "application/x-iso9660-image"],
    'html':    ["htm", "text/html"],
    'lnk':     ["application/x-ms-shortcut"],
}
_FORMAT_ALIASES = {a: f for f, aliases in _FORMATS.items() for a in aliases}
_HASHTYPES_MAP = {'md5': 32, 'sha1': 40, 'sha224': 56, 'sha256': 64, 'sha384': 96, 'sha512': 128}
_MAX_LOOKUPS = 100
_MIN_BACKOFF = 300

logger = logging.getLogger("malsearch")


def _cache_file(name):
    """ Get the path of the given file in the user cache directory. """
    from os.path import expanduser, join
    try:
        from platformdirs import user_cache_dir
        return join(user_cache_dir("malsearch"), name)
    except ImportError:
        return join(expanduser("~/.cache/malsearch"), name)


def _filename_hashes(path, *types):
    """ Get the hashes (of the given types) that the name of a file contains, unless the file is only derived from the
         sample with this hash (e.g. a report). """
    import re
    name = path.split("/")[-1].lower()
    if name.endswith(_DERIVED_FILES):
        return []
    pattern = "|".join(f"[0-9a-f]{{{_HASHTYPES_MAP[t]}}}" for t in types)
    return re.findall(f"(?<![0-9a-f])(?:{pattern})(?![0-9a-f])", name)


def _format_tags(*values):
    """ Get the tags of a feed entry from the file type values given by the service (strings or lists of strings): the
         values themselves, the first word of each (e.g. "pe32" for "PE32 executable (GUI) Intel 80386") and the
         file formats they map to. An empty set means that the file format is unknown. """
    tags = set()
    for value in values:
        for v in (value if isinstance(value, (list, tuple)) else [value]):
            if not isinstance(v, str) or (v := v.strip().lower()) in ("", "unknown"):
                continue
            tags.update({v, v.split()[0].rstrip(",;:")})
    return tags | {_FORMAT_ALIASES[t] for t in tags if t in _FORMAT_ALIASES}


def _magic_format(data):
    """ Get the normalized file format of a file from its magic bytes (and, for ZIP and OLE files, from the names of the
         files or streams they contain), or None if it is not recognized. """
    if not isinstance(data, (bytes, bytearray)) or len(data) < 2:
        return
    data = bytes(data)
    if data[:4] == b"\x7fELF":
        return "elf"
    if data[:2] == b"MZ":
        return "pe"
    if data[:4] in (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe"):
        return "macho"
    if data[:4] == b"\xca\xfe\xba\xbe":
        # fat Mach-O binaries and Java classes share their magic bytes ; the former then give their (small) number of
        #  architectures, the latter their version (45 and later)
        return "macho" if int.from_bytes(data[4:8], "big") < 45 else "jar"
    if data[:4] == b"dex\n":
        return "dex"
    if b"%PDF-" in data[:1024]:
        return "pdf"
    if data[:5] == b"{\\rtf":
        return "office"
    if data[:8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1":
        # OLE files: Office documents have streams with plain names, unlike MSI packages, whose names are encoded
        if any(n.encode("utf-16-le") in data for n in ["WordDocument", "Workbook", "Book", "PowerPoint Document"]):
            return "office"
        return
    if data[:4] == b"PK\x03\x04":
        import zipfile
        from io import BytesIO
        try:
            with zipfile.ZipFile(BytesIO(data)) as z:
                names = z.namelist()
        except Exception:
            return "archive"
        if "AndroidManifest.xml" in names or "classes.dex" in names:
            return "apk"
        if any(n.startswith(("word/", "xl/", "ppt/")) for n in names):
            return "office"
        if "META-INF/MANIFEST.MF" in names or any(n.endswith(".class") for n in names):
            return "jar"
        return "archive"
    if data[:20] == b"L\x00\x00\x00" + bytes.fromhex("0114020000000000c000000000000046"):
        return "lnk"
    if data.startswith((b"Rar!\x1a\x07", b"7z\xbc\xaf\x27\x1c", b"\x1f\x8b", b"BZh", b"\xfd7zXZ\x00", b"MSCF")) or \
       data[257:262] == b"ustar" or data[0x8001:0x8006] == b"CD001":
        return "archive"
    if data[:2] == b"#!":
        return "script"
    if data[:1024].lstrip(b"\xef\xbb\xbf \t\r\n").lower().startswith((b"<!doctype html", b"<html")):
        return "html"


def _valid_format(fmt):
    """ Check that the given file format is one of the normalized file formats (e.g. "pe"). """
    if (f := str(fmt).strip().lower()) not in _FORMATS:
        raise ValueError(f"unknown file format '{fmt}' (choose among: {', '.join(_FORMATS)})")
    return f


def _hash_type(hash, *types):
    try:
        return {v: k for k, v in _HASHTYPES_MAP.items()}[len(_valid_hash(hash))]
    except ValueError:
        pass


def _server_message(response):
    """ Get the error message from a JSON response, if any (e.g. "Invalid API key", "unknown_auth_key"). """
    try:
        data = response.json()
        # e.g. {"errors": [{"code": 4, "message": "Invalid API key"}]}
        if isinstance(errors := data.get('errors'), list) and len(errors) > 0 and isinstance(errors[0], dict):
            data = errors[0]
        # e.g. {"error": {"code": 401000, "messages": ["Unauthorized"]}}
        if isinstance(error := data.get('error'), dict):
            data = error
        if isinstance(messages := data.get('messages'), list) and len(messages) > 0 and isinstance(messages[0], str):
            return messages[0]
        return next(v for k in ["message", "description", "error", "detail", "result", "query_status"] if isinstance(v := data.get(k), str))
    except Exception:
        return


def _valid_lookups(n):
    """ Check that the given maximum number of file format lookups is a non-negative integer. """
    try:
        if (n := int(n)) >= 0:
            return n
    except (TypeError, ValueError):
        pass
    raise ValueError("maximum number of lookups must be a non-negative integer")


def _valid_hash(hash, *types):
    import re
    pattern = "|".join(f"[0-9a-f]{{{_HASHTYPES_MAP[t]}}}" for t in (types or _HASHTYPES_MAP.keys()))
    if re.fullmatch(f"(?:{pattern})", hash, re.I) is None:
        raise ValueError("hash type not supported")
    return hash.lower()


def _write_config(config):
    """ Write the configuration file, only readable and writable by its owner as it holds the API keys.
    
    :param config: ConfigParser instance, with the path of the configuration file as its attribute "path"
    """
    import os
    with open(config.path, 'w', opener=lambda p, flags: os.open(p, flags, 0o600)) as f:
        os.chmod(config.path, 0o600)  # also applies to an existing file, before writing the keys
        config.write(f)


def hashtype(*types):
    def _wrapper(f):
        from functools import wraps
        @wraps(f)
        def _subwrapper(*args, **kwargs):
            _valid_hash(args[0] if isinstance(args[0], str) else args[1], *types)
            if not isinstance(args[0], str):
                args[0].hash = args[1]
            return f(*args, **kwargs)
        return _subwrapper
    return _wrapper


class HashNotFoundError(Exception):
    __module__ = 'builtins'
    
    def __init__(self, hash, name):            
        super().__init__(f"{hash} is not known to {name}")
builtins.HashNotFoundError = HashNotFoundError


class HashMismatchError(Exception):
    __module__ = 'builtins'
    
    def __init__(self, hash, computed, name):
        super().__init__(f"{name} served content that does not match {hash} (got {computed})")
builtins.HashMismatchError = HashMismatchError


class ServiceUnavailable(Exception):
    __module__ = 'builtins'
    
    def __init__(self, name, reason=None):            
        super().__init__(f"{name} seems to be currently unavailable{[f' ({reason})', ''][reason is None]}")
builtins.ServiceUnavailable = ServiceUnavailable


class _Base:
    _feed_formats = False  # whether the feed of the service gives the file format of its entries
    _format_map = {}       # normalized file formats mapped to the values of the service's own file type filter
    # a client whose feed does not give the file format of its entries may define _lookup_format(hash), returning the
    #  file type values of a sample from another request to the service (one per entry, hence capped by max_lookups)
    
    def __init__(self, **kwargs):
        self.name = self.__class__.__name__.lower()
        self._error = False
        self._output_dir = "./"
        self._check_hash = True
        self._formats = None
        self._n = None
        # backward compatibility: "postcheck" was the former name of "check_hash"
        if 'postcheck' in kwargs and 'check_hash' not in kwargs:
            kwargs['check_hash'] = kwargs.pop('postcheck')
        for k, v in kwargs.items():
            setattr(self, f"_{k}", v)
        lookups = getattr(self, "_max_lookups", None)
        self._max_lookups = _MAX_LOOKUPS if lookups is None else _valid_lookups(lookups)
    
    def _decode(self, codec):
        try:
            import codext as codecs
        except ImportError:
            import codecs
        try:
            self.content = self.content.encode()
        except:
            pass
        try:
            self.content = codecs.decode(self.content, codec)
        except ValueError as e:
            [logger.debug, logger.error][self._error](f"cannot decode ({e})")
        except Exception as e:
            logger.exception(e)
        return self
    
    def _extract(self, *passwords):
        """ Keep the file of the archive that matches the hash of the sample, if the content is an archive that is not
             the sample itself (e.g. an APK). """
        import hashlib
        import zlib
        from io import BytesIO
        from pyzipper import AESZipFile, BadZipFile
        htype = _hash_type(self.hash)
        if hashlib.new(htype, self.content).hexdigest() == self.hash or self.content[:2] != b"PK":
            return self
        try:
            # AESZipFile also reads regular archives
            with AESZipFile(BytesIO(self.content)) as z:
                for name in z.namelist():
                    for pwd in (None, ) + passwords:
                        try:
                            data = z.read(name, pwd=pwd)
                        except (BadZipFile, NotImplementedError, RuntimeError, zlib.error):
                            continue
                        if hashlib.new(htype, data).hexdigest() == self.hash:
                            self.content = data
                            return self
        except BadZipFile:
            pass
        return self
    
    def _check(self, hash):
        """ Check that the downloaded content matches the given hash (unless check_hash is False) ; otherwise, drop the
             content and raise HashMismatchError. """
        import hashlib
        if self._check_hash and (htype := _hash_type(hash)) is not None:
            if (computed := hashlib.new(htype, self.content).hexdigest()) != hash.lower():
                del self.content
                raise HashMismatchError(hash.lower(), computed, self.__class__.__name__)
        return self
    
    def _feed_supports(self, formats):
        """ Whether the feed of the service can be filtered on (at least one of) the given file formats, either because
             it gives (or can look up) the file format of its entries or because the service filters on it. """
        return self._feed_formats or callable(getattr(self, "_lookup_format", None)) or \
               any(_valid_format(f) in self._format_map for f in formats)
    
    def _format_values(self):
        """ Values of the service's own file type filter for the selected file formats, without duplicates. """
        return list(dict.fromkeys(v for f in self._formats or [] for v in self._format_map.get(_valid_format(f), [])))
    
    def _filter_feed(self, entries):
        """ Yield the hashes of the feed entries, given as tuples (hash, file type values...), leaving out those whose
             file format is not among the selected ones (formats), if any, including those with an unknown format. The
             format of an entry without file type values is looked up, if the client can (_lookup_format), up to
             max_lookups entries. """
        formats = {_valid_format(f) for f in self._formats or []}
        lookup = getattr(self, "_lookup_format", None) if formats else None
        lookups, unknown, capped = 0, 0, False
        for h, *types in entries:
            if formats:
                if len(tags := _format_tags(*types)) == 0 and lookup is not None:
                    if lookups < self._max_lookups:
                        lookups += 1
                        try:
                            tags = _format_tags(*lookup(h))
                        except HashNotFoundError:
                            pass
                        except ServiceUnavailable as e:
                            # e.g. rate limit or quota reached: no more lookups
                            logger.debug(e)
                            lookup = None
                    else:
                        capped = True
                if len(tags) == 0:
                    unknown += 1
                    continue
                if len(tags & formats) == 0:
                    continue
            yield h
        if unknown > 0:
            logger.warning(f"{self.name}: left out {unknown} feed entries without file format"
                           f"{f' (file format lookups limited to {self._max_lookups})' if capped else ''}")
    
    def _save(self, filename=None):
        """ Save the downloaded content under the hash of the sample, or under the given filename, after checking that
             it matches this hash (or the filename, if it is a hash itself, e.g. for unpacked files). """
        import os
        from os.path import join
        try:
            c = self.content
        except AttributeError:
            if self.enabled:
                [logger.debug, logger.error][self._error]("cannot save (no content downloaded)")
            return self
        # never write a file whose content does not match its hash
        self._check(filename or self.hash)
        try:
            # samples may be executables ; never make them executable, only readable and writable by the owner
            path = join(self._output_dir, filename or self.hash)
            with open(path, 'wb', opener=lambda p, flags: os.open(p, flags, 0o600)) as f:
                f.write(c)
            os.chmod(path, 0o600)  # also applies when overwriting an existing sample
        except Exception as e:
            logger.exception(e)
        return self
    
    def _unzip(self, password=None):
        from io import BytesIO
        try:
            with BytesIO(self.content) as buffer:
                from pyzipper import AESZipFile
                from zipfile import ZipFile
                for ZipClass in [ZipFile, AESZipFile]:
                    try:
                        with ZipClass(buffer) as zip_file:
                            if password:
                                zip_file.setpassword(password)
                            with zip_file.open(zip_file.namelist()[0]) as file:
                                self.content = file.read()
                                logger.debug("unzipped with {ZipClass}")
                                break
                    except NotImplementedError:
                        continue
        except AttributeError:
            if self.enabled:
                [logger.debug, logger.error][self._error]("cannot unzip (no content downloaded)")
        except Exception as e:
            logger.exception(e)
        return self
    
    @property
    def enabled(self):
        return not hasattr(self, "_config") or \
               not self._config.has_section("Disabled") or \
               self.name not in self._config['Disabled']


class API(_Base):
    _disabled = {}
    _invalid_key = lambda s, r: r.status_code == 403
    _missing_key = set()
    
    def __disable(self, seconds, reason, hint=""):
        """ Disable the client for the given number of seconds, in memory (so that requests already in progress stop
             too) and in the configuration file if any (so that it persists across runs). """
        import datetime as dt
        from contextlib import nullcontext
        now = dt.datetime.now()
        until = now + dt.timedelta(seconds=seconds)
        with getattr(self, "_lock", None) or nullcontext():
            first = API._disabled.get(self.name, now) <= now
            API._disabled[self.name] = until
            if hasattr(self, "_config"):
                if not self._config.has_section("Disabled"):
                    self._config.add_section("Disabled")
                self._config['Disabled'][self.name] = dt.datetime.strftime(until, "%d/%m/%Y %H:%M:%S")
                _write_config(self._config)
        if first:
            logger.warning(f"{self.name} {reason} and was disabled until {until:%d/%m/%Y %H:%M:%S}{hint}")
        raise ServiceUnavailable(self.__class__.__name__, reason)
    
    def _fetch(self, url, **kwargs):
        """ Thread-safe GET on a full URL, for building an index in parallel, as _get stores its result in the instance.
             The API key is not sent. """
        from requests import exceptions, get
        self._ready()
        try:
            r = get(url, **kwargs)
            r.raise_for_status()
        except exceptions.RequestException as e:
            # do not give the exception itself as its message may contain the URL
            raise ServiceUnavailable(self.__class__.__name__, e.__class__.__name__)
        return r
    
    def _github_tree(self, repo):
        """ List the files of a GitHub repository. """
        r = self._fetch(f"https://api.github.com/repos/{repo}/git/trees/HEAD", params={'recursive': 1})
        return [i for i in r.json()['tree'] if i['type'] == "blob"]
    
    def _ready(self):
        """ Check that the client has its API key, if it needs one, and that it is not disabled. """
        import datetime as dt
        if getattr(self, "_requires_key", True) and not getattr(self, "_api_key", None):
            if self.name not in API._missing_key:
                API._missing_key.add(self.name)
                logger.warning(f"Did you forget to set up the API key for client '{self.name}' ?")
            raise ServiceUnavailable(self.__class__.__name__, "no API key")
        if (until := API._disabled.get(self.name)) and until > dt.datetime.now():
            raise ServiceUnavailable(self.__class__.__name__, f"disabled until {until:%d/%m/%Y %H:%M:%S}")
    
    def __request(self, path, **kwargs):
        from requests import exceptions, get, post
        self._ready()
        if not getattr(self, "_pre_condition", lambda: True)():
            raise HashNotFoundError(self.hash, self.__class__.__name__)
        for i in ["headers", "params"]:
            for k, v in getattr(self, f"_{i}", {}).items():
                kwargs[i] = kwargs[i] or {}
                kwargs[i].setdefault(k, v)
            if (n := getattr(self, f"_api_key_{i.rstrip('s')}", None)) and getattr(self, "_api_key", None):
                d = kwargs.pop(i, {}) or {}
                d[n] = self._api_key
                kwargs[i] = d
        if (n := getattr(self, "_auth_method", None)) and getattr(self, "_api_key", None):
            kwargs['headers'] = kwargs['headers'] or {}
            kwargs['headers']['Authorization'] = f"{n} {self._api_key}"
        # never check a response against the JSON of a previous one
        vars(self).pop("json", None)
        try:
            r = (get if 'params' in kwargs else post)(f"{self.url}/{path}", **kwargs)
        except exceptions.RequestException as e:
            # do not log the exception itself as its message may contain the URL, hence the API key
            raise ServiceUnavailable(self.__class__.__name__, e.__class__.__name__)
        try:
            r.raise_for_status()
            self.content = r.content
        except exceptions.RequestException as e:
            if r.status_code == 429:
                # wait as long as the service asks (Retry-After in seconds) if it says so
                try:
                    seconds = int(r.headers.get('Retry-After'))
                except (TypeError, ValueError):
                    seconds = getattr(self, "backoff", _MIN_BACKOFF)
                self.__disable(seconds, f"hit its rate limit or quota ({r.status_code} - {r.reason})")
            elif self._invalid_key(r):
                msg = f" ; server said: {m}" if (m := _server_message(r)) else ""
                self.__disable(getattr(self, "backoff", _MIN_BACKOFF),
                               f"rejected the API key ({r.status_code} - {r.reason})", f" ; check out your API key{msg}")
            elif r.status_code == 404:
                raise HashNotFoundError(getattr(self, "hash", path), self.__class__.__name__)
            elif 500 <= r.status_code < 600:
                raise ServiceUnavailable(self.__class__.__name__, f"{r.status_code} - {r.reason}")
            else:
                # do not log the exception itself as its message contains the URL, hence possibly the API key
                logger.error(f"{self.name} returned {r.status_code} - {r.reason}")
        try:
            self.json = r.json()
            if 'content' in self.json.keys():
                self.content = self.json['content']
        except:
            pass
        if not getattr(self, "_post_condition", lambda: True)():
            raise HashNotFoundError(self.hash, self.__class__.__name__)

    def _get(self, path, params=None, headers=None):
        """ Perform a GET request.
        
        :param path:    API endpoint (relative path).
        :param params:  Dictionary of URL parameters.
        :param headers: Optional dictionary of request headers.
        :return:        JSON data or error message.
        """
        self.__request(path, params=params, headers=headers)
        return self
    
    def _post(self, path, data=None, json=None, headers=None):
        """ Perform a POST request.

        :param path:    API endpoint (relative path).
        :param data:    Dictionary or list of tuples for form-encoded data.
        :param json:    Dictionary to send JSON data.
        :param headers: Optional dictionary of request headers.
        :return:        JSON data or error message.
        """
        self.__request(path, data=data, json=json, headers=headers)
        return self


class _RemoteFile(io.RawIOBase):
    """ Read-only file on a web server, read with range requests, e.g. for listing a ZIP archive or getting one of its
         files without downloading it entirely. """
    def __init__(self, client, url, size):
        self._client, self._url, self._size, self._pos = client, url, size, 0
    
    def readable(self):
        return True
    
    def readinto(self, buffer):
        if (n := min(len(buffer), self._size - self._pos)) <= 0:
            return 0
        # do not keep parts of files in the requests cache, as it does not tell them apart
        r = self._client._fetch(self._url, headers={'Range': f"bytes={self._pos}-{self._pos+n-1}",
                                                    'Cache-Control': "no-store"})
        if r.status_code != 206 or len(r.content) != n:
            raise ServiceUnavailable(self._client.__class__.__name__, "unexpected partial content")
        buffer[:n] = r.content
        self._pos += n
        return n
    
    def seek(self, offset, whence=io.SEEK_SET):
        self._pos = max(0, offset + {io.SEEK_SET: 0, io.SEEK_CUR: self._pos, io.SEEK_END: self._size}[whence])
        return self._pos
    
    def seekable(self):
        return True
    
    def tell(self):
        return self._pos


class Archives(API):
    """ Base class for the clients of static file collections without an API for searching hashes. The hashes are indexed
         on first use, then cached locally per archive so that only new or changed archives are indexed again. """
    _requires_key = False
    _invalid_key = lambda s, r: False
    
    def __init_subclass__(cls, **kwargs):
        super().__init_subclass__(**kwargs)
        cls._index_lock, cls._samples = threading.Lock(), None
    
    def _list_archives(self):
        """ Get the archives of the collection as a dictionary of their versions (any JSON value that changes along with
             the archive). """
        raise NotImplementedError
    
    def _list_samples(self, archive, version):
        """ Get the samples of an archive as a dictionary of their locations per hash. """
        raise NotImplementedError
    
    def _index(self):
        """ Map the hashes of the samples to their archives and their locations in these. """
        cls = self.__class__
        with cls._index_lock:
            if cls._samples is None:
                import json
                import os
                path = _cache_file(f"{self.name}.json")
                try:
                    with open(path) as f:
                        cache = json.load(f)
                except (OSError, ValueError):
                    cache = {}
                try:
                    index = self._update(cache)
                except ServiceUnavailable as e:
                    if not cache:
                        raise
                    logger.warning(f"{self.name}: cannot update the index ({e}), hence using the cached one")
                    index = cache
                else:
                    os.makedirs(os.path.dirname(path), exist_ok=True)
                    with open(f"{path}.tmp", 'w') as f:
                        json.dump(index, f)
                    os.replace(f"{path}.tmp", path)
                cls._samples = {h: (archive, a['version'], location) for archive, a in index.items()
                                for h, location in a['samples'].items()}
        return cls._samples
    
    def _update(self, cache):
        from concurrent.futures import ThreadPoolExecutor
        archives = self._list_archives()
        index = {a: cache[a] for a, version in archives.items() if a in cache and cache[a]['version'] == version}
        
        def _samples(archive):
            try:
                samples = self._list_samples(archive, archives[archive])
            except ServiceUnavailable as e:
                # not cached, hence retried on the next run
                logger.debug(f"{self.name}: cannot index {archive} ({e})")
                return
            except Exception as e:
                # unreadable archive, cached as empty until it changes
                logger.debug(f"{self.name}: cannot index {archive} ({e})")
                samples = {}
            return archive, {'version': archives[archive], 'samples': samples}
        
        if todo := [a for a in archives if a not in index]:
            logger.info(f"{self.name}: indexing {len(todo)} archive(s), this may take a while...")
            with ThreadPoolExecutor(max_workers=8) as executor:
                index.update(r for r in executor.map(_samples, todo) if r is not None)
        return index
    
    def _locate(self, hash):
        """ Get the archive of a sample, the version of this archive and the location of the sample in it. """
        self.hash = hash.lower()
        if (entry := self._index().get(self.hash)) is None:
            raise HashNotFoundError(self.hash, self.__class__.__name__)
        return entry
    
    def _open(self, url, size, buffer_size=1 << 16):
        """ Open a remote ZIP archive without downloading it entirely. """
        from pyzipper import AESZipFile
        # AESZipFile also reads regular archives
        return AESZipFile(io.BufferedReader(_RemoteFile(self, url, size), buffer_size))


class Web(_Base):
    def _get(self, path, params=None, headers=None):
        """ Perform a GET request.
        
        :param path:    API endpoint (relative path).
        :param params:  Dictionary of URL parameters.
        :param headers: Optional dictionary of request headers.
        :return:        BeautifulSoup-parsed HTML object or None.
        """
        from bs4 import BeautifulSoup
        from requests import exceptions, get
        try:
            r = get(path, params=params, headers=headers)
            r.raise_for_status()
            return BeautifulSoup(r.content, "html.parser")
        except exceptions.RequestException as e:
            return

