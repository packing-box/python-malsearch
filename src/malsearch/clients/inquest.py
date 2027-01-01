# -*- coding: UTF-8 -*-
import threading

from .__common__ import _filename_hashes, _hash_type, hashtype, API, HashNotFoundError


__all__ = ["InQuest"]


class InQuest(API):
    doc = "https://github.com/InQuest/malware-samples"
    url = "https://raw.githubusercontent.com/InQuest/malware-samples/HEAD"
    # public repository, hence no API key and no key to reject
    _requires_key = False
    _invalid_key = lambda s, r: False
    _index_lock = threading.Lock()
    _paths = None

    def _index(self):
        """ Map the hashes in the file names to the paths of the files, those named exactly after the hash first. """
        with InQuest._index_lock:
            if InQuest._paths is None:
                paths = {}
                for path in sorted((i['path'] for i in self._github_tree("InQuest/malware-samples")),
                                   key=lambda p: len(p.split("/")[-1])):
                    for h in _filename_hashes(path, "md5", "sha1", "sha256"):
                        paths.setdefault(h, []).append(path)
                InQuest._paths = paths
        return InQuest._paths

    def get_malware_feed(self):
        yield from self._filter_feed((h, ) for h in self._index())

    @hashtype("md5", "sha1", "sha256")
    def get_file_by_hash(self, hash):
        import hashlib
        from urllib.parse import quote
        self.hash = hash.lower()
        if (paths := self._index().get(self.hash)) is None:
            raise HashNotFoundError(self.hash, self.__class__.__name__)
        # several files may be named after the same sample (e.g. a document and its macros)
        for path in paths:
            self._get(quote(path))
            if hashlib.new(_hash_type(self.hash), self.content).hexdigest() == self.hash:
                break
        self._save()

