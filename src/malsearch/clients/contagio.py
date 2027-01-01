# -*- coding: UTF-8 -*-
from .__common__ import _filename_hashes, hashtype, Archives, ServiceUnavailable


__all__ = ["Contagio"]

_HASHES = ["md5", "sha1", "sha256"]
_XMLNS = "{http://s3.amazonaws.com/doc/2006-03-01/}"


class Contagio(Archives):
    doc = "https://contagiodump.blogspot.com"
    url = "https://s3.amazonaws.com/contagio.deependresearch.org"
    # the "API key" is the password scheme of the archives, obtained from Contagio's author
    _requires_key = True

    def _list_archives(self):
        from xml.etree import ElementTree
        archives, params = {}, {'list-type': 2}
        while True:
            root = ElementTree.fromstring(self._fetch(f"{self.url}/", params=params).content)
            for item in root.iter(f"{_XMLNS}Contents"):
                key, etag, size = (item.findtext(f"{_XMLNS}{n}") for n in ["Key", "ETag", "Size"])
                if key.lower().endswith(".zip"):
                    archives[key] = [etag, int(size)]
            if (token := root.findtext(f"{_XMLNS}NextContinuationToken")) is None:
                return archives
            params = {'list-type': 2, 'continuation-token': token}

    def _list_samples(self, archive, version):
        from urllib.parse import quote
        # the names of the files are readable without the password
        with self._open(f"{self.url}/{quote(archive)}", version[1]) as z:
            return {h: i.filename for i in z.infolist() if not i.is_dir()
                    for h in _filename_hashes(i.filename, *_HASHES)}

    def _password(self, archive):
        """ Apply the password scheme to an archive: {name} stands for its name without extension, {last} for the last
             character of this name. """
        name = archive.split("/")[-1][:-len(".zip")]
        return self._api_key.replace("{name}", name).replace("{last}", name[-1:]).encode()

    def get_malware_feed(self):
        yield from self._filter_feed((h, ) for h in self._index())

    @hashtype(*_HASHES)
    def get_file_by_hash(self, hash):
        import zlib
        from pyzipper import BadZipFile
        from urllib.parse import quote
        archive, version, name = self._locate(hash)
        with self._open(f"{self.url}/{quote(archive)}", version[1], 1 << 20) as z:
            try:
                self.content = z.read(name, pwd=self._password(archive))
            except (BadZipFile, NotImplementedError, RuntimeError, zlib.error):
                # some archives may not follow the scheme, hence the client is not disabled
                raise ServiceUnavailable(self.__class__.__name__, f"cannot decrypt {archive.split('/')[-1]}, check out "
                                                                  "the password scheme")
        self._save()

