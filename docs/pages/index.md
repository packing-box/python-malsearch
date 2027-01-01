# MalSearch

MalSearch is a Python library and command-line tool that downloads malware samples by hash from multiple malware databases, through their APIs. For each hash, it tries the configured services in turn until one of them returns the sample. Some services also provide a feed of recent sample hashes, which MalSearch can download in one go.

## Quick start

1. Install MalSearch:

    ```sh
    pip install malsearch
    ```

2. Get an API key from at least one service. For instance, abuse.ch provides a [free key](https://auth.abuse.ch/) that works for both Malware Bazaar and URLhaus. Add it for each of them; the key is asked without being displayed:

    ```sh
    malsearch add-key malwarebazaar
    malsearch add-key urlhaus
    ```

3. Download a sample by its hash:

    ```console
    $ malsearch 2037f9b7dd268eef7d2e950b27c6cf80e3ba692d262c785ab67b04dc71c99bf9 -o samples
    INFO:malsearch:found 2037f9b7dd268eef7d2e950b27c6cf80e3ba692d262c785ab67b04dc71c99bf9 on MalwareBazaar !
    ```

    The sample is saved as `samples/2037f9b7...`. If no service has it, MalSearch displays `could not find <hash>` instead.

4. Or download recent samples, without knowing any hash:

    ```sh
    malsearch -m -n 10 --format pe -o samples
    ```

## When to use it

- **You have hashes** from a report, a rule or a dataset, and you need the files. MalSearch asks each service in turn, so you do not have to know which one has them.
- **You need recent samples**, for instance to build a dataset or to test a detection rule. MalSearch collects them from the feeds, by [file format](feeds.md#file-formats) if needed.
- **You are writing a tool** that needs samples. The [Python API](api.md) handles the authentication, archives, rate limits and errors of each service.

## Supported services

| Service | Name in config | Download by | Feed | Notes |
|:--|:--|:--|:--:|:--|
| [AndroZoo](clients/androzoo.md) | `androzoo` | SHA256 | | Android apps only ; API key granted on request |
| [ANY.RUN](clients/anyrun.md) | `anyrun` | MD5, SHA1, SHA256 | | requires a TI Lookup license |
| [Contagio](clients/contagio.md) | `contagio` | MD5, SHA1, SHA256 | ✓ | needs the archives' password scheme (from the author) |
| [Hybrid Analysis](clients/hybridanalysis.md) | `hybridanalysis` | SHA256 | ✓ | downloading requires a vetted account |
| [InQuest](clients/inquest.md) | `inquest` | MD5, SHA1, SHA256 | ✓ | no API key ; mostly documents and scripts |
| [Joe Sandbox](clients/joesandbox.md) | `joesandbox` | MD5, SHA1, SHA256 | | downloading may require a Cloud Pro account |
| [Koodous](clients/koodous.md) | `koodous` | SHA256 | | Android apps only ; no downloads with the free plan |
| [Maldatabase](clients/maldatabase.md) | `maldatabase` | | ✓ | hash feed only |
| [Malpedia](clients/malpedia.md) | `malpedia` | MD5, SHA256 | | |
| [MalShare](clients/malshare.md) | `malshare` | MD5, SHA1, SHA256 | ✓ | |
| [Malware Bazaar](clients/malwarebazaar.md) | `malwarebazaar` | MD5, SHA1, SHA256 | ✓ | at most 2000 downloads per day |
| [Malware-Feed](clients/malwarefeed.md) | `malwarefeed` | SHA256 | ✓ | uses a GitHub token instead of an API key |
| [Malware Museum](clients/malwaremuseum.md) | `malwaremuseum` | MD5, SHA1, SHA256 | ✓ | no API key ; MS-DOS viruses from the 1980s and 1990s |
| [MetaDefender](clients/metadefender.md) | `metadefender` | MD5, SHA1, SHA256 | ✓ | downloads for malware exchange partners only |
| [PolySwarm](clients/polyswarm.md) | `polyswarm` | MD5, SHA1, SHA256 | | |
| [SOREL-20M](clients/sorel20m.md) | `sorel20m` | SHA256 | | no API key ; Windows PE only (static dataset, 2020) |
| [theZoo](clients/thezoo.md) | `thezoo` | MD5, SHA1, SHA256 | ✓ | no API key ; first use indexes ~420 MB of archives |
| [Triage](clients/triage.md) | `triage` | MD5, SHA1, SHA256, SHA512 | | |
| [UnpacMe](clients/unpacme.md) | `unpacme` | SHA256 | ✓ | paid plan ; monthly download limit ; supports `-u` |
| [URLhaus](clients/urlhaus.md) | `urlhaus` | SHA256 | ✓ | same Auth-Key as Malware Bazaar |
| [VirusShare](clients/virusshare.md) | `virusshare` | MD5, SHA1, SHA224, SHA256, SHA384, SHA512 | | |
| [VirusSign](clients/virussign.md) | `virussign` | MD5 | ✓ | no API key ; only its ~1000 samples on GitHub |
| [VirusTotal](clients/virustotal.md) | `virustotal` | MD5, SHA1, SHA256 | | downloading requires a premium API key ; supports `-u` |
| [VXVault](clients/vxvault.md) | `vxvault` | MD5 | ✓ | uses a username and password ; HTTP only |

A service is only asked for the hash types it supports. Some services require a specific, sometimes paid, account to download samples: see each client's page.

## Where to go next

- [Installation](installation.md) and [Configuration](configuration.md): install MalSearch and set up your API keys.
- [Usage](usage.md): the usual tasks step by step, from the command line and from Python.
- [Command line](cli/malsearch.md): all the options of the `malsearch` tool.
- [Feeds and file formats](feeds.md): get recent samples, and what each feed covers.
- [Examples](examples.md): complete tasks, such as downloading the samples of a report or collecting samples every day.
- [Clients](clients/index.md): requirements and usage examples for each service.
- [Python API](api.md): use MalSearch from your own code.
- [How it works](internals.md): client selection, rate limits, caching and how samples are saved.
- [Handling samples safely](safety.md): what MalSearch does and does not protect you from.
- [Troubleshooting](troubleshooting.md): error messages and their solutions.

!!! warning "Handle with care"

    The downloaded files are **live malware**. MalSearch saves them readable and writable by their owner only (permissions `600`), never executable, but you should still only handle them in an isolated environment. See [Handling samples safely](safety.md).
