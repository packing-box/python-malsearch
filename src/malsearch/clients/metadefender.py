# -*- coding: UTF-8 -*-
from .__common__ import hashtype, API, HashNotFoundError, ServiceUnavailable


__all__ = ["MetaDefender"]


class MetaDefender(API):
    doc = "https://www.opswat.com/docs/mdcloud/metadefender-cloud-api-v4"
    url = "https://api.metadefender.com/v4"
    _api_key_header = "apikey"
    # a missing or invalid key gives 401 ({"error": {"code": 401000, "messages": ["Unauthorized"]}}) ; 403 is assumed
    #  to mean that the key lacks the privilege (sample sharing is reserved to partners of the malware exchange program)
    _invalid_key = lambda s, r: r.status_code in (401, 403)

    def _lookup_format(self, hash):
        """ Get the file type values of a sample from its hash lookup, as the feed does not give them (one request per
             hash, counted against the lookup limit of the API key). """
        self._get(f"hash/{hash}")
        data = getattr(self, "json", None)
        if not isinstance(info := data.get('file_info') if isinstance(data, dict) else None, dict):
            return ()
        # e.g. {"file_type_category": "E", "file_type_description": "Executable File", "file_type_extension": "exe/dll"}
        ext = info.get('file_type_extension')
        return (ext.split("/") if isinstance(ext, str) else ext), info.get('file_type_description')

    def get_malware_feed(self):
        # infected hashes of the last 30 days (requires a license with feed access)
        self._get("feed/infected/latest")
        yield from self._filter_feed((h['sha256'].lower(), ) for h in getattr(self, "json", {}).get('hashes') or []
                                     if isinstance(h, dict) and h.get('sha256'))

    @hashtype("md5", "sha1", "sha256")
    def get_file_by_hash(self, hash):
        # only available to the partners of OPSWAT's malware exchange program
        self._get(f"file/{hash}/download")
        # the API returns a download link ; the field name is not documented
        data = getattr(self, "json", None)
        link = next((v for k in ["url", "download_url", "link", "download_link"]
                     if isinstance(data, dict) and isinstance(v := data.get(k), str) and v.startswith("http")), None)
        if link is None:
            raise HashNotFoundError(hash, self.__class__.__name__)
        from requests import exceptions, get
        try:
            # pre-signed link, hence no API key
            r = get(link)
            r.raise_for_status()
        except exceptions.RequestException as e:
            raise ServiceUnavailable(self.__class__.__name__, e.__class__.__name__)
        self.content = r.content
        # MetaDefender Cloud does not store the files of an archive separately, hence the downloaded file may be an
        #  archive that contains the sample
        self._extract(b"infected")._save()

