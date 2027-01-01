# -*- coding: UTF-8 -*-
from .__common__ import hashtype, API


__all__ = ["VXVault"]


class VXVault(API):
    doc = "http://vxvault.net"
    url = "http://vxvault.net"  # not available through HTTPS
    _auth_method = "Basic"
    _invalid_key = lambda s, r: r.status_code in (401, 403)

    def __init__(self, **kwargs):
        from base64 import b64encode
        super().__init__(**kwargs)
        # the "API key" is given as "username:password"
        if getattr(self, "_api_key", None):
            self._api_key = b64encode(self._api_key.encode()).decode()

    def get_malware_feed(self):
        import re
        self._get("ViriList.php", params={'s': 0, 'm': 100})
        hashes = re.findall(rb"ViriList\.php\?MD5=([0-9a-fA-F]{32})", self.content)
        yield from self._filter_feed((h.decode().lower(), ) for h in dict.fromkeys(hashes))

    @hashtype("md5")
    def get_file_by_hash(self, hash):
        self.hash = hash.lower()
        self._get(f"files/{self.hash.upper()}.zip")._extract(b"infected")._save()

