# -*- coding: UTF-8 -*-
from .__common__ import _valid_hash, hashtype, logger, API, HashNotFoundError


__all__ = ["MalShare"]


class MalShare(API):
    doc = "https://malshare.com/doc.php"
    url = "https://malshare.com"
    _api_key_param = "api_key"
    # an invalid key gives 400 ("User specified in `api_key` GET variable does not exist")
    _invalid_key = lambda s, r: r.status_code in (401, 403) or r.status_code == 400 and "does not exist" in r.text
    # values of "type" for the action "type" (file types as given by libmagic, e.g. "PE32 executable (GUI)..."); PE32,
    #  PE32+, HTML and PDF are those of MalShare's statistics, ELF and Zip are assumed from libmagic
    _format_map = {
        'pe':      ["PE32", "PE32+"],
        'elf':     ["ELF"],
        'pdf':     ["PDF"],
        'archive': ["Zip"],
        'html':    ["HTML"],
    }
    
    def _typed_feed(self, values):
        """ Yield the hashes of the past 24 hours of the given file types, filtered by MalShare. """
        for value in values:
            try:
                self._get("api.php", params={'action': "type", 'type': value})
            except HashNotFoundError:
                logger.debug(f"{self.name}: no sample for file type '{value}'")
                continue
            # list of hashes or of objects with the hashes, like getlist
            for sample in getattr(self, "json", None) if isinstance(getattr(self, "json", None), list) else []:
                h = sample.get('sha256') if isinstance(sample, dict) else sample
                try:
                    yield _valid_hash(h)
                except (TypeError, ValueError):
                    continue
    
    def get_malware_feed(self):
        if self._formats:
            # MalShare's file types do not tell the format of the entries of getlist, hence filtered by MalShare
            yield from self._typed_feed(self._format_values())
            return
        # hashes of the past 24 hours
        self._get("api.php", params={'action': "getlist"})
        if isinstance(data := getattr(self, "json", None), list):
            for sample in data:
                if isinstance(sample, dict) and sample.get('sha256'):
                    yield from self._filter_feed([(sample['sha256'].lower(), )])
    
    @hashtype("md5", "sha1", "sha256")
    def get_file_by_hash(self, hash):
        self._get("api.php", params={'action': "getfile", 'hash': hash})._save()

