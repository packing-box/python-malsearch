# Contributing

Contributions are welcome, especially **new malware database clients**.

## Reporting issues

Open an issue on [GitHub](https://github.com/packing-box/python-malsearch/issues) and include:

- the MalSearch version and the Python version;
- the exact command or code and its output (without your API keys).

## Security

Please do **not** report vulnerabilities in public issues. See the [security policy](https://github.com/packing-box/python-malsearch/blob/main/SECURITY.md): report them privately through the repository's *Security* tab (*Report a vulnerability*).

Dependencies are monitored by Dependabot and audited with [pip-audit](https://github.com/pypa/pip-audit) by the `security` workflow (`.github/workflows/security.yml`), on every push and pull request to `main` and weekly.

## Development setup

```console
$ git clone https://github.com/packing-box/python-malsearch
$ cd python-malsearch
$ pip install -e .
$ pip install pytest pytest-cov
$ pytest --cov=malsearch
```

pytest and coverage are configured in `pyproject.toml`. CI (`.github/workflows/python-package.yml`) runs the tests on Python 3.10 to 3.14 and publishes the coverage badge to the `coverage-badge` branch.

## Adding a client

Each client is a module of `src/malsearch/clients/`. MalSearch finds it by itself: the class listed in the module's `__all__` becomes available as `malsearch.<Class>`, and its lowercase name is its name in the configuration file.

For instance, `src/malsearch/clients/example.py` for a service that takes its API key in a header and serves samples in ZIP archives:

```python
# -*- coding: UTF-8 -*-
from .__common__ import hashtype, API


__all__ = ["Example"]


class Example(API):
    doc = "https://example.com/api/doc"
    url = "https://example.com/api/v1"
    _api_key_header = "X-Api-Key"
    _feed_formats = True
    _invalid_key = lambda s, r: r.status_code in (401, 403)

    def get_malware_feed(self):
        self._get("recent")
        yield from self._filter_feed((s['sha256'], s.get('file_type')) for s in self.json['samples'])

    @hashtype("md5", "sha256")
    def get_file_by_hash(self, hash):
        self._get(f"samples/{hash}")._extract(b"infected")._save()
```

| Element | Purpose |
|:--|:--|
| `doc`, `url` | link to the API documentation, and base URL of the requests |
| `_api_key_header`, `_api_key_param` or `_auth_method` | how to send the API key: in the given header, in the given URL parameter, or as `Authorization: <method> <key>` |
| `_requires_key = False` | for a service without API key |
| `_invalid_key` | tells from a response whether the service rejected the key, which disables the client (default: status `403`) |
| `_get`, `_post` | send a request to a path relative to `url`; the answer is in `self.content` and, if it is a JSON object or list, in `self.json`. Errors such as `404` and `429` are already handled |
| `Archives` | base class to use instead of `API` for a static collection of archives without an API for searching hashes: define `_list_archives` and `_list_samples`, then call `_locate(hash)` to get the location of a sample from the cached index (see `virussign.py`) |
| `@hashtype(...)` | the hash types that the service supports; the other ones are refused without any request |
| `_extract(password)` | gets the file that matches the hash if the content is a ZIP archive |
| `_save()` | checks the content against the hash, then writes it to the output directory |
| `get_malware_feed` | only for a service with a feed; `_filter_feed` takes tuples with the hash and the file type, if known, and applies the `--format` filter |
| `_feed_formats = True` | the feed gives the file type of its samples, so `--format` can be used |

Then:

1. add tests in `tests/test_clients_<name>.py`, with mocked responses (`mock.patch("requests.get", ...)`): the tests must neither need an API key nor download malware. `tests/test_clients_triage.py` is a good starting point;
2. add a page in `docs/pages/clients/`, and list it in the `nav` of `docs/mkdocs.yml`;
3. add the service to the tables of `README.md`, `docs/pages/index.md` and `docs/pages/clients/index.md`, and to the sample configuration of `README.md` and `docs/pages/configuration.md`.

## Releasing

The version is stored in `src/malsearch/VERSION.txt`. On every push to `main`, CI checks whether that version is already on PyPI. If not, it builds the package and publishes it.

## Building this documentation

```console
$ pip install -r docs/requirements.txt
$ mkdocs serve -f docs/mkdocs.yml          # live preview at http://127.0.0.1:8000
$ mkdocs build --strict -f docs/mkdocs.yml # what Read the Docs runs
```

Read the Docs builds the site from `.readthedocs.yaml` at the root of the repository.
