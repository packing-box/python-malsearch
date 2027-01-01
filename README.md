<p align="center"><img src="https://github.com/packing-box/python-malsearch/raw/main/docs/pages/img/logo.png" width="152"></p>
<h1 align="center">MalSearch <a href="https://twitter.com/intent/tweet?text=MalSearch%20-%20Search%20for%20samples%20from%20various%20malware%20databases.%0D%0APython%20library%20for%20getting%20samples%20from%20multiple%20malware databases.%0D%0Ahttps%3a%2f%2fgithub%2ecom%2fpacking-box%2fpython-malsearch%0D%0A&hashtags=python,programming,malware"><img src="https://img.shields.io/badge/Tweet--lightgrey?logo=twitter&style=social" alt="Tweet" height="20"/></a></h1>
<h3 align="center">Search for samples from various malware databases.</h3>

[![PyPi](https://img.shields.io/pypi/v/malsearch.svg)](https://pypi.python.org/pypi/malsearch/)
[![Python Versions](https://img.shields.io/pypi/pyversions/malsearch.svg)](https://pypi.python.org/pypi/malsearch/)
[![Read The Docs](https://readthedocs.org/projects/python-malsearch/badge/?version=latest)](https://python-malsearch.readthedocs.io/en/latest/?badge=latest)
[![Build Status](https://github.com/packing-box/python-malsearch/actions/workflows/python-package.yml/badge.svg)](https://github.com/packing-box/python-malsearch/actions/workflows/python-package.yml)
[![Security](https://github.com/packing-box/python-malsearch/actions/workflows/security.yml/badge.svg)](https://github.com/packing-box/python-malsearch/actions/workflows/security.yml)
[![Coverage Status](https://raw.githubusercontent.com/packing-box/python-malsearch/coverage-badge/docs/coverage.svg)](#)
[![License](https://img.shields.io/pypi/l/malsearch.svg)](https://pypi.python.org/pypi/malsearch/)

MalSearch is a Python library and command-line tool that downloads malware samples by hash. You give it a hash, and it asks each malware database you have an account for, in turn, until one returns the sample. It handles the authentication, archives and rate limits of each service, and checks that each file matches its hash before saving it.

It can also download recent samples, without knowing any hash, from the services that publish a feed.

> :warning: The downloaded files are **live malware**. They are never saved as executable, but only handle them in an isolated environment: see [Handling samples safely](https://python-malsearch.readthedocs.io/en/latest/safety.html).

**[Documentation](https://python-malsearch.readthedocs.io/en/latest/)** : [Configuration](https://python-malsearch.readthedocs.io/en/latest/configuration.html) | [Usage](https://python-malsearch.readthedocs.io/en/latest/usage.html) | [Command line](https://python-malsearch.readthedocs.io/en/latest/cli/malsearch.html) | [Feeds](https://python-malsearch.readthedocs.io/en/latest/feeds.html) | [Examples](https://python-malsearch.readthedocs.io/en/latest/examples.html) | [Python API](https://python-malsearch.readthedocs.io/en/latest/api.html) | [How it works](https://python-malsearch.readthedocs.io/en/latest/internals.html) | [Troubleshooting](https://python-malsearch.readthedocs.io/en/latest/troubleshooting.html)

## :fast_forward: Quick start

1. Install MalSearch (Python 3.10 or later):

    ```sh
    pip install malsearch
    ```

2. Get an API key from at least one service. For instance, abuse.ch provides a [free key](https://auth.abuse.ch/) that works for both Malware Bazaar and URLhaus. Add it for each of them; the key is asked without being displayed:

    ```sh
    malsearch add-key malwarebazaar
    malsearch add-key urlhaus
    ```

3. Download a sample:

    ```console
    $ malsearch 2037f9b7dd268eef7d2e950b27c6cf80e3ba692d262c785ab67b04dc71c99bf9 -o samples
    INFO:malsearch:found 2037f9b7dd268eef7d2e950b27c6cf80e3ba692d262c785ab67b04dc71c99bf9 on MalwareBazaar !
    ```

## :card_index: Supported services

| Service                                                         | Name in config   | Download by                               | Feed | Notes                                                  |
|:----------------------------------------------------------------|:-----------------|:------------------------------------------|:----:|:-------------------------------------------------------|
| [ANY.RUN](https://any.run/api-documentation/)                   | `anyrun`         | MD5, SHA1, SHA256                         |      | requires a TI Lookup license                           |
| [AndroZoo](https://androzoo.uni.lu/api_doc)                     | `androzoo`       | SHA256                                    |      | Android apps only ; API key granted on request         |
| [Contagio](https://contagiodump.blogspot.com)                   | `contagio`       | MD5, SHA1, SHA256                         | ✓    | needs the archives' password scheme (from the author)  |
| [Hybrid Analysis](https://hybrid-analysis.com/docs/api/v2)      | `hybridanalysis` | SHA256                                    | ✓    | downloading requires a vetted account                  |
| [InQuest](https://github.com/InQuest/malware-samples)           | `inquest`        | MD5, SHA1, SHA256                         | ✓    | no API key ; mostly documents and scripts              |
| [Joe Sandbox](https://github.com/joesecurity/jbxapi)            | `joesandbox`     | MD5, SHA1, SHA256                         |      | downloading may require a Cloud Pro account            |
| [Koodous](https://docs.koodous.com/api/apks.html)               | `koodous`        | SHA256                                    |      | Android apps only ; no downloads with the free plan    |
| [Maldatabase](https://maldatabase.com/api-doc.html)             | `maldatabase`    |                                           | ✓    |                                                        |
| [Malpedia](https://malpedia.caad.fkie.fraunhofer.de/usage/api)  | `malpedia`       | MD5, SHA256                               |      |                                                        |
| [MalShare](https://malshare.com/doc.php)                        | `malshare`       | MD5, SHA1, SHA256                         | ✓    |                                                        |
| [Malware Bazaar](https://bazaar.abuse.ch/api)                   | `malwarebazaar`  | MD5, SHA1, SHA256                         | ✓    | at most 2000 downloads per day                         |
| [Malware-Feed](https://github.com/MalwareSamples/Malware-Feed)  | `malwarefeed`    | SHA256                                    | ✓    | uses a GitHub token instead of an API key              |
| [Malware Museum](https://archive.org/details/malwaremuseum)     | `malwaremuseum`  | MD5, SHA1, SHA256                         | ✓    | no API key ; MS-DOS viruses from the 1980s and 1990s   |
| [MetaDefender](https://docs.opswat.com/mdcloud)                 | `metadefender`   | MD5, SHA1, SHA256                         | ✓    | downloads for malware exchange partners only           |
| [PolySwarm](https://github.com/polyswarm/polyswarm-api)         | `polyswarm`      | MD5, SHA1, SHA256                         |      |                                                        |
| [SOREL-20M](https://github.com/sophos/SOREL-20M)                | `sorel20m`       | SHA256                                    |      | no API key ; Windows PE only (static dataset, 2020)    |
| [theZoo](https://github.com/ytisf/theZoo)                      | `thezoo`         | MD5, SHA1, SHA256                         | ✓    | no API key ; first use indexes ~420 MB of archives     |
| [Triage](https://tria.ge/docs)                                  | `triage`         | MD5, SHA1, SHA256, SHA512                 |      |                                                        |
| [UnpacMe](https://api.unpac.me)                                 | `unpacme`        | SHA256                                    | ✓    | paid plan ; monthly download limit ; supports `-u`     |
| [URLhaus](https://urlhaus-api.abuse.ch)                         | `urlhaus`        | SHA256                                    | ✓    | same Auth-Key as the other abuse.ch services           |
| [VirusShare](https://virusshare.com/apiv2_reference)            | `virusshare`     | MD5, SHA1, SHA224, SHA256, SHA384, SHA512 |      |                                                        |
| [VirusSign](https://github.com/VirusSign/malware-samples)       | `virussign`      | MD5                                       | ✓    | no API key ; only its ~1000 samples on GitHub          |
| [VirusTotal](https://docs.virustotal.com/reference/overview)    | `virustotal`     | MD5, SHA1, SHA256                         |      | downloading requires a premium API key ; supports `-u` |
| [VXVault](http://vxvault.net)                                   | `vxvault`        | MD5                                       | ✓    | uses a username and password ; HTTP only               |

A service is only asked for the hash types it supports. *Feed* means that the service publishes recent hashes, which `malsearch -m` uses. Each service has its own [documentation page](https://python-malsearch.readthedocs.io/en/latest/clients/index.html) with its requirements and limits.

## :sunglasses: Usage

### Configuration

MalSearch reads the API keys from an INI configuration file, by default `~/.malsearch.conf`. Each key is set in the `API keys` section under the client's name from the table above; only the clients listed there are used, except a client named with `--select`, which gets a warning if its key is missing. The clients are tried in the order of the file, so put first those with the highest limits. InQuest, Malware Museum, SOREL-20M, theZoo and VirusSign need no key: list them with an empty value (e.g. `thezoo =`) to use them.

theZoo only publishes the hashes of its archives, not of the samples inside. On first use, MalSearch downloads every archive listed in theZoo's `maldb.db` (about 420 MB, which takes several minutes) and builds an index of the sample hashes in the user cache directory (`~/.cache/malsearch/thezoo.json` on Linux). Later runs only download the archives that changed. Contagio, Malware Museum and VirusSign are indexed in the same way, but in about a minute at most.

Set a key with `malsearch add-key`, which creates the file if needed. It asks for the key without displaying it, so that it does not end up in your shell history. The client name can be completed with <kbd>Tab</kbd>, either at the prompt when you leave it out or in your shell once [completion is enabled](https://python-malsearch.readthedocs.io/en/latest/cli/malsearch.html#shell-completion):

```console
$ malsearch add-key virustotal
API key for virustotal (not displayed): 
virustotal API key saved in /home/user/.malsearch.conf
```

You can also edit the file yourself. This example lists every service; leave out those you have no account for:

```ini
[API keys]
androzoo = YOUR-KEY
anyrun = YOUR-KEY
contagio = YOUR-PASSWORD-SCHEME
hybridanalysis = YOUR-KEY
inquest = 
joesandbox = YOUR-KEY
koodous = YOUR-TOKEN
maldatabase = YOUR-KEY
malpedia = YOUR-KEY
malshare = YOUR-KEY
malwarebazaar = YOUR-KEY
malwarefeed = YOUR-GITHUB-TOKEN
malwaremuseum = 
metadefender = YOUR-KEY
polyswarm = YOUR-KEY
sorel20m = 
thezoo = 
triage = YOUR-KEY
unpacme = YOUR-KEY
urlhaus = YOUR-KEY
virusshare = YOUR-KEY
virussign = 
virustotal = YOUR-KEY
vxvault = USERNAME:PASSWORD
```

When a service hits its rate limit or rejects its API key, MalSearch disables that client for a while. It records this in a `Disabled` section of the same file, with an expiration date (`DD/MM/YYYY HH:MM:SS`), and re-enables the client automatically once that date has passed. You can also add an entry yourself to disable a client temporarily. An entry whose value is not a date disables the client until you remove it:

```ini
[Disabled]
virustotal = 31/12/2026 15:06:26
malwarefeed = off
```

MalSearch rewrites the file when it updates this section or adds a key, which removes any comments from it.

### Command line

```sh
# download a sample (MD5, SHA1, SHA224, SHA256, SHA384 or SHA512) to the current directory
malsearch 2037f9b7dd268eef7d2e950b27c6cf80e3ba692d262c785ab67b04dc71c99bf9

# only query some clients (or exclude some with --skip) ; put the hashes first, as --select and --skip take all
#  the names that follow them
malsearch 094fd325049b8a9cf6d3e5ef2a6d4cc6a567d7d49c35f8bb8dd9e3c6acf3d78d --select malwarebazaar virustotal

# download every hash from a newline-separated list into the "samples" folder, without the requests cache
malsearch -f hashes.txt -o samples --disable-cache

# download the latest samples published by the hash feeds
malsearch -m -o samples

# idem, only keeping the Windows and Linux executables
malsearch -m -o samples --format pe elf

# only download 10 samples from the hash feeds
malsearch -m -n 10 -o samples

# download a packed sample along with its unpacked files
malsearch 094fd325049b8a9cf6d3e5ef2a6d4cc6a567d7d49c35f8bb8dd9e3c6acf3d78d -u --select virustotal -o samples

# extract the SHA256 hashes from a report, then download the samples
grep -Eow '[0-9a-fA-F]{64}' report.txt | sort -u > hashes.txt
malsearch -f hashes.txt -o samples
```

| Option                          | Description                                                                           |
|:--------------------------------|:--------------------------------------------------------------------------------------|
| `-f`, `--from-file FILE`        | read hashes from a file (one per line)                                                |
| `-m`, `--from-malware-feed`     | get hashes from the malware feeds                                                     |
| `--format FORMAT [FORMAT ...]`  | only keep the feed entries of the given file formats (e.g. `pe`, `elf`, `apk`)        |
| `--max-lookups N`               | look up the file format of at most N entries per feed that does not give it           |
| `-n`, `--number N`              | only take the first N distinct hashes from the malware feeds                          |
| `-c`, `--config FILE`           | INI configuration file (default: `~/.malsearch.conf`)                                 |
| `-o`, `--output-dir DIR`        | output directory for downloaded samples (default: `.`)                                |
| `--select NAME [NAME ...]`      | only use the given clients                                                            |
| `--skip NAME [NAME ...]`        | do not use the given clients                                                          |
| `-u`, `--unpacked`              | also download the unpacked versions of a packed sample (VirusTotal, UnpacMe)          |
| `--disable-cache`               | disable the requests cache ("not found" answers are otherwise cached for one day)     |
| `--no-check-hash`               | do not check that downloaded samples match their hashes                               |
| `-v`, `--verbose`               | display debug information                                                             |
| `-h`, `--help`                  | show the help message                                                                 |

Each sample is saved under its hash as the filename, and samples that already exist in the output directory are skipped. For each hash, the clients are tried in turn until one returns the sample. Several hashes are downloaded in parallel, with a progress bar if [`tqdm`](https://pypi.org/project/tqdm/) is installed.

If a sample is not found, run the command again with `-v` to see the answer of each service:

```console
$ malsearch 594e519ae499312b29433b7dd8a97ff068defcba9755b6d5d00e84c524d67b06 -v
DEBUG:malsearch:clients: malshare
DEBUG:malsearch:trying malshare...
DEBUG:malsearch:594e519ae499312b29433b7dd8a97ff068defcba9755b6d5d00e84c524d67b06 is not known to MalShare
WARNING:malsearch:could not find 594e519ae499312b29433b7dd8a97ff068defcba9755b6d5d00e84c524d67b06
```

See [Troubleshooting](https://python-malsearch.readthedocs.io/en/latest/troubleshooting.html) for the other messages.

### Python

The same features are available from Python. Unlike the command line, the functions below do not create the output directory, so make sure it exists first:

```python
from malsearch import download_sample, download_samples, get_samples_feed

# download samples, using the same options as on the command line
download_samples("2037f9b7dd268eef7d2e950b27c6cf80e3ba692d262c785ab67b04dc71c99bf9",
                 config="~/.malsearch.conf", output_dir="samples", select=["malwarebazaar", "virustotal"])

# download a single sample and see which service provided it (None if it was not found or already exists)
client = download_sample("094fd325049b8a9cf6d3e5ef2a6d4cc6a567d7d49c35f8bb8dd9e3c6acf3d78d",
                         config="~/.malsearch.conf", output_dir="samples")
if client is not None:
    print(client.name, len(client.content))

# iterate over the hashes of the PE files from the malware feeds
for h in get_samples_feed(config="~/.malsearch.conf", formats=["pe"]):
    print(h)
```

You can also use a single client directly, without a configuration file. It raises an exception if it cannot provide the sample:

```python
from malsearch import MalwareBazaar
from malsearch.clients.__common__ import HashNotFoundError, ServiceUnavailable

client = MalwareBazaar(api_key="YOUR-KEY", output_dir="samples")
try:
    client.get_file_by_hash("2037f9b7dd268eef7d2e950b27c6cf80e3ba692d262c785ab67b04dc71c99bf9")
    print(len(client.content), "bytes")
except HashNotFoundError:
    print("unknown sample")
except ServiceUnavailable as e:
    print(e)  # e.g. network error, rate limit or rejected API key
```

See the [Python API](https://python-malsearch.readthedocs.io/en/latest/api.html) for all the arguments and errors, and the [Examples](https://python-malsearch.readthedocs.io/en/latest/examples.html) for complete scripts.

## :handshake: Contributing

Contributions are welcome, especially new clients: see [how to add one](https://python-malsearch.readthedocs.io/en/latest/contributing.html). Please report vulnerabilities privately, as explained in the [security policy](https://github.com/packing-box/python-malsearch/blob/main/SECURITY.md).


<p align="center"><a href="#"><img src="https://img.shields.io/badge/Back%20to%20top--lightgrey?style=social" alt="Back to top" height="20"/></a></p>
