# -*- coding: UTF-8 -*-
from .__common__ import hashtype, API


__all__ = ["HybridAnalysis"]


class HybridAnalysis(API):
    doc = "https://hybrid-analysis.com/docs/api/v2"
    url = "https://hybrid-analysis.com/api/v2"
    _feed_formats = True
    _api_key_header = "api-key"

    def get_malware_feed(self):
        # summary of the last 250 reports from the past 24 hours
        self._get("feed/latest")
        # "type" is a libmagic description (e.g. "PE32 executable (GUI) Intel 80386, for MS Windows") and "type_short"
        #  a list of tags (e.g. ["peexe", "64bits"])
        yield from self._filter_feed((r['sha256'], r.get('type'), r.get('type_short'))
                                     for r in getattr(self, "json", {}).get('data') or [] if r.get('sha256'))

    @hashtype("sha256")
    def get_file_by_hash(self, hash):
        # default key limits: 5 requests/minute and 200/hour ; downloading requires a vetted account
        self._get(f"overview/{hash}/sample")
        # the sample comes gzipped
        if getattr(self, "content", b"")[:2] == b"\x1f\x8b":
            import gzip
            self.content = gzip.decompress(self.content)
        self._save()

