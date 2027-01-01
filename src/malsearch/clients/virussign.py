# -*- coding: UTF-8 -*-
from .__common__ import _filename_hashes, hashtype, Archives


__all__ = ["VirusSign"]


class VirusSign(Archives):
    doc = "https://github.com/VirusSign/malware-samples"
    url = "https://raw.githubusercontent.com/VirusSign/malware-samples/HEAD"

    def _list_archives(self):
        return {i['path']: [i['sha'], i['size']] for i in self._github_tree("VirusSign/malware-samples")
                if i['path'].endswith(".zip")}

    def _list_samples(self, archive, version):
        from urllib.parse import quote
        with self._open(f"{self.url}/{quote(archive)}", version[1]) as z:
            return {h: name for name in z.namelist() for h in _filename_hashes(name, "md5")}

    def get_malware_feed(self):
        yield from self._filter_feed((h, ) for h in self._index())

    @hashtype("md5")
    def get_file_by_hash(self, hash):
        from urllib.parse import quote
        archive, version, name = self._locate(hash)
        with self._open(f"{self.url}/{quote(archive)}", version[1], 1 << 20) as z:
            self.content = z.read(name)
        self._save()

