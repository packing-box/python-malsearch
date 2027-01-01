# Python API

MalSearch can be used in two ways from Python: through high-level functions that use your [configuration file](configuration.md), like the command line, or through a single client.

| You want to... | Use |
|:--|:--|
| download many samples from any service | [`download_samples`](#download_samples) |
| download one sample and know where it came from | [`download_sample`](#download_sample) |
| get recent hashes | [`get_samples_feed`](#get_samples_feed) |
| query one given service, handle its errors yourself, or do without a configuration file | a [client](#clients) |

Unlike the command line, the Python API does not create the output directory, so make sure it exists first. Otherwise, the samples are not saved: MalSearch logs the error but does not raise it.

For a first contact, see [Usage](usage.md); for complete scripts, see [Examples](examples.md).

## High-level functions

### `download_samples`

```python
download_samples(*hashes, max_workers=3 * cpu_count(), check_hash=True, config=None, **kwargs)
```

Downloads the given samples in parallel, trying the configured clients in turn for each hash. It returns nothing: use `download_sample` to know which client found a sample, or check which files exist in the output directory.

```python
import os
from malsearch import download_samples

os.makedirs("samples", exist_ok=True)
download_samples("2037f9b7dd268eef7d2e950b27c6cf80e3ba692d262c785ab67b04dc71c99bf9",
                 "094fd325049b8a9cf6d3e5ef2a6d4cc6a567d7d49c35f8bb8dd9e3c6acf3d78d",
                 config="~/.malsearch.conf", output_dir="samples", select=["malwarebazaar", "virustotal"])
```

### `download_sample`

```python
download_sample(hash, config=None, check_hash=True, **kwargs)
```

Downloads a single sample. It returns the client that found the sample, whose `content` attribute holds the sample, or `None` if no client found it (or if the sample already exists in the output directory, unless `overwrite=True`). Give the hash in lowercase; `download_samples` converts it itself.

```python
from malsearch import download_sample

if (client := download_sample("2037f9b7dd268eef7d2e950b27c6cf80e3ba692d262c785ab67b04dc71c99bf9",
                              config="~/.malsearch.conf", output_dir="samples")) is not None:
    print(f"found on {client.name} ({len(client.content)} bytes)")
```

### `get_samples_feed`

```python
get_samples_feed(config=None, formats=None, n=None, max_lookups=100, **kwargs)
```

Yields the hashes from the feeds of the configured clients that have one, in the order of the clients, each hash only once (the same sample is often published by several feeds).

```python
from malsearch import download_samples, get_samples_feed

hashes = list(get_samples_feed(config="~/.malsearch.conf", skip=["malwarefeed"]))
download_samples(*hashes, config="~/.malsearch.conf", output_dir="samples")
```

With `formats`, it only yields the hashes of the samples of the given [file formats](#file-formats):

```python
hashes = list(get_samples_feed(config="~/.malsearch.conf", formats=["pe", "elf"]))
```

With `n`, it stops after `n` hashes, so as to propose a list of candidates rather than every hash of the feeds; the next clients are then not queried. The services only publish recent samples (e.g. the past hour for Malware Bazaar, the past 24 hours for MalShare), hence it may yield fewer hashes:

```python
hashes = list(get_samples_feed(config="~/.malsearch.conf", formats=["pe"], n=10))
```

### Arguments

| Argument | Description |
|:--|:--|
| `config` | path to the [configuration file](configuration.md), as a string (not a `pathlib.Path`), or a `ConfigParser` object (see [below](#configuration-without-a-file)). **Required**: see [Invalid arguments](#invalid-arguments) |
| `output_dir` | output directory (default: current directory) |
| `select` | list of the names of the clients to use (default: all the configured ones) |
| `skip` | list of the names of the clients not to use |
| `unpacked` | also download the unpacked files of a packed sample ([VirusTotal](clients/virustotal.md), [UnpacMe](clients/unpacme.md)) |
| `overwrite` | download a sample even if it already exists in the output directory (default: `False`) |
| `check_hash` | check that the downloaded content matches the requested hash before saving it; a client that serves another content is skipped, with a warning, and the next one is tried (default: `True`) |
| `max_workers` | number of parallel downloads, for `download_samples` only (default: 3 times the number of CPUs) |
| `formats` | list of [file formats](#file-formats) to keep from the feeds, for `get_samples_feed` only (default: all) |
| `n` | maximum number of distinct hashes to take from the feeds, after the `formats` filter, for `get_samples_feed` only (default: all) |
| `max_lookups` | maximum number of entries per feed whose file format is looked up with another request to the service (see [How feeds are filtered](feeds.md#how-feeds-are-filtered)), for `get_samples_feed` only, with `formats` (default: `100`) |

The other keyword arguments are passed to the clients (see below).

### Invalid arguments

The high-level functions never raise an error because of a service, nor because a sample is not found. They only do so for invalid arguments:

| Case | Result |
|:--|:--|
| no `config` | an error is logged and `None` is returned, including by `get_samples_feed`, which then cannot be iterated over |
| the configuration file does not exist or is invalid | `ValueError` |
| no `API keys` section | `KeyError` |
| unknown format, or `n` lower than 1 | `ValueError`, when the iteration over `get_samples_feed` starts |
| invalid hash | no error: it is reported as not found |

### Configuration without a file

`config` can be a `ConfigParser` object with an `API keys` section, so the keys can come from somewhere else than `~/.malsearch.conf`.

In a container, prefer a secret mounted as a file, in the format of the [configuration file](configuration.md):

```python
from configparser import ConfigParser
from malsearch import download_samples

config = ConfigParser()
config.read("/run/secrets/malsearch.conf")   # only read, never written by MalSearch
```

Where only environment variables are available, such as in many CI services:

```python
import os
from configparser import ConfigParser
from malsearch import download_samples

config = ConfigParser(interpolation=None)   # so that a key can contain a "%"
config["API keys"] = {"malwarebazaar": os.environ["MALWAREBAZAAR_KEY"], "inquest": ""}

os.makedirs("samples", exist_ok=True)
download_samples("2037f9b7dd268eef7d2e950b27c6cf80e3ba692d262c785ab67b04dc71c99bf9",
                 config=config, output_dir="samples")
```

!!! warning "Environment variables leak more easily than a file"

    A configuration file with permissions `600` is the safer choice on your own machine. Environment variables are:

    - passed on to every program that yours starts;
    - often included in crash reports, debug output and CI logs;
    - visible in the settings of a container (e.g. with `docker inspect`) when they are set there;
    - readable by root and by the other processes of the same user, like the file.

    If you use them, let the secret store of your CI service or a secret manager set them. Do not type `export MALWAREBAZAAR_KEY=...` in a shell, which may save the key in its history, and do not put keys in a `Dockerfile` or in a versioned `.env` file. Do not run samples in the same environment either.

In both cases, MalSearch does not write the configuration to disk: a client that reaches its rate limit is only disabled until the end of the program.

## Clients

Each client can also be used on its own, without a configuration file. The class names are listed on the [Clients](clients/index.md) page.

```python
from malsearch import MalwareBazaar

client = MalwareBazaar(api_key="YOUR-KEY", output_dir="samples", error=True)
client.get_file_by_hash("2037f9b7dd268eef7d2e950b27c6cf80e3ba692d262c785ab67b04dc71c99bf9")
```

### Constructor arguments

| Argument | Description |
|:--|:--|
| `api_key` | API key (or token) of the service; not needed for [InQuest](clients/inquest.md), [Malware Museum](clients/malwaremuseum.md), [SOREL-20M](clients/sorel20m.md), [theZoo](clients/thezoo.md) and [VirusSign](clients/virussign.md) |
| `output_dir` | output directory (default: `./`) |
| `unpacked` | also download the unpacked files ([VirusTotal](clients/virustotal.md), [UnpacMe](clients/unpacme.md)) |
| `error` | log decoding, extraction and saving failures as errors instead of debug messages (default: `False`) |
| `formats` | list of [file formats](#file-formats) that `get_malware_feed` keeps (default: all) |
| `max_lookups` | maximum number of feed entries whose file format `get_malware_feed` looks up, with `formats` ([MetaDefender](clients/metadefender.md) only; default: `100`) |
| `check_hash` | check that the downloaded content matches the hash before saving it, and raise `HashMismatchError` if it does not (default: `True`); unpacked files are checked against their own hashes. `postcheck`, its former name, is still accepted |

### Methods and attributes

| Name | Description |
|:--|:--|
| `get_file_by_hash(hash)` | download the sample and save it in the output directory, under its hash (all clients but Maldatabase) |
| `get_malware_feed()` | yield hashes from the service's feed (only the clients with a feed) |
| `content` | content of the last download, as bytes |
| `name` | client name, as in the configuration file |
| `url`, `doc` | base URL of the API and link to its documentation |

### Errors

`get_file_by_hash` raises:

- `ValueError` if the service does not support this hash type;
- `HashNotFoundError` if the service does not know the sample;
- `HashMismatchError` if the downloaded content does not match the hash (nothing is saved then), unless `check_hash=False`;
- `ServiceUnavailable` if the service cannot be reached, answers with a server error, has no API key, or is disabled (rate limit or rejected key).

`get_malware_feed` raises `ServiceUnavailable` in the same cases.

```python
from malsearch import VirusTotal
from malsearch.clients.__common__ import HashNotFoundError, ServiceUnavailable

client = VirusTotal(api_key="YOUR-KEY", output_dir="samples")
try:
    client.get_file_by_hash("2037f9b7dd268eef7d2e950b27c6cf80e3ba692d262c785ab67b04dc71c99bf9")
except HashNotFoundError:
    print("unknown sample")
except ServiceUnavailable as e:
    print(e)
```

The high-level functions catch these errors and try the next client. You can do the same with your own list of clients, for instance to read the API keys from environment variables instead of a configuration file:

```python
import os
from malsearch import MalShare, MalwareBazaar
from malsearch.clients.__common__ import HashMismatchError, HashNotFoundError, ServiceUnavailable

def fetch(sha256, output_dir="samples"):
    for cls, var in [(MalwareBazaar, "MALWAREBAZAAR_KEY"), (MalShare, "MALSHARE_KEY")]:
        client = cls(api_key=os.environ.get(var), output_dir=output_dir)
        try:
            client.get_file_by_hash(sha256)
            return client.content
        except (HashMismatchError, HashNotFoundError, ServiceUnavailable) as e:
            print(f"{client.name}: {e}")
```

## Logging

MalSearch logs through the `malsearch` logger:

```python
import logging

logging.basicConfig(level=logging.INFO)          # which client found each sample, missing samples
logging.getLogger("malsearch").setLevel(logging.DEBUG)   # every attempt
```

## Caching

The command line caches the "not found" answers of the services for one day (see [How it works](internals.md#requests-cache)). The Python API does not: install a cache yourself with [`requests-cache`](https://requests-cache.readthedocs.io) if you need one, for instance the same as the command line:

```python
from requests_cache import install_cache

install_cache("malsearch", use_cache_dir=True, expire_after=86400, allowable_codes=[404],
              allowable_methods=["GET", "POST"], ignored_parameters=["api_key", "apikey"])
```

## File formats

The values accepted by `formats` (`pe`, `elf`, `office`, ...) are listed in [Feeds and file formats](feeds.md#file-formats), along with the feeds that can be filtered.
