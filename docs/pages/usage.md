# Usage

This page goes through the usual tasks, from the command line and from Python. It assumes that MalSearch is [installed](installation.md) and that at least one service is [configured](configuration.md).

!!! warning "Live malware"

    MalSearch downloads **live malware**. Read [Handling samples safely](safety.md) before you start.

## At a glance

| You want to... | Command line | Python |
|:--|:--|:--|
| [add a service](#add-a-service) | `malsearch add-key malshare` | |
| [download a sample](#download-a-sample) | `malsearch <hash> -o samples` | `download_sample(...)` |
| [download a list of samples](#download-several-samples) | `malsearch -f hashes.txt -o samples` | `download_samples(...)` |
| [choose the services](#choose-the-services) | `--select`, `--skip` | `select=[...]`, `skip=[...]` |
| [get recent samples](#get-recent-samples) | `malsearch -m -n 10 -o samples` | `get_samples_feed(...)` |
| [get the unpacked files](#get-the-unpacked-files) | `-u` | `unpacked=True` |
| [see what happens](#see-what-happens) | `-v` | the `malsearch` logger |

All the options are described in [`malsearch`](cli/malsearch.md) and [Python API](api.md).

## Add a service

Get an API key from a service (see the "Requirements" section of its [page](clients/index.md)), then add it. The key is asked without being displayed:

```sh
malsearch add-key malwarebazaar
```

To try MalSearch without any account, add a service that needs no key instead:

```sh
malsearch add-key inquest
```

See [Choosing services](clients/index.md#choosing-services) for which ones to start with.

## Download a sample

Give its hash, and the folder to save it in:

```console
$ malsearch d347e095369aba294f674331054df8469b12d5e3260deb168827142d862f88d6 -o samples
INFO:malsearch:found d347e095369aba294f674331054df8469b12d5e3260deb168827142d862f88d6 on InQuest !
```

The services are tried in the order of the configuration file, until one returns the sample. It is saved under its hash, here `samples/d347e095...`.

From Python, create the folder first. `download_sample` returns the client that found the sample:

```python
import os
from malsearch import download_sample

os.makedirs("samples", exist_ok=True)
client = download_sample("d347e095369aba294f674331054df8469b12d5e3260deb168827142d862f88d6",
                         config="~/.malsearch.conf", output_dir="samples")
if client is not None:
    print(f"found on {client.name}: {len(client.content)} bytes")
```

### Which hash to use

Use the SHA256 whenever you have it, as most services accept it. Each service only supports some hash types, and MalSearch does not ask it for the others:

- with an MD5 or a SHA1, the services that only accept SHA256 (e.g. [Hybrid Analysis](clients/hybridanalysis.md) or [URLhaus](clients/urlhaus.md)) are left out;
- [VirusSign](clients/virussign.md) and [VXVault](clients/vxvault.md) only accept MD5;
- SHA224, SHA384 and SHA512 are only accepted by [VirusShare](clients/virusshare.md), and SHA512 by [Triage](clients/triage.md).

The sample is saved under the hash that you gave. The same sample requested by MD5 then by SHA256 is therefore downloaded twice, under two names.

## Download several samples

Give several hashes, or a file with one hash per line:

```sh
malsearch <hash1> <hash2> <hash3> -o samples
malsearch -f hashes.txt -o samples
```

They are downloaded in parallel, and those that are already in the output folder are skipped. You can therefore stop the command and run it again: it continues where it stopped.

```python
from malsearch import download_samples

with open("hashes.txt") as f:
    hashes = f.read().split()
download_samples(*hashes, config="~/.malsearch.conf", output_dir="samples")
```

`hashes.txt` must only contain hashes: see how to [extract them from a report](examples.md#download-the-samples-of-a-threat-report), and how to [list those that were not found](examples.md#list-the-samples-that-were-not-found) afterwards.

## Choose the services

By default, MalSearch uses every service of the configuration file. Only use some of them, or leave some out, with their [names in configuration](clients/index.md):

```sh
malsearch <sha256> -o samples --select malwarebazaar malshare
malsearch <sha256> -o samples --skip virustotal
```

```python
download_samples(*hashes, config="~/.malsearch.conf", output_dir="samples", skip=["virustotal"])
```

Put the hashes **before** `--select` and `--skip`, which take all the names that follow them. Neither option changes the order in which the services are tried: see [Choosing the order](configuration.md#choosing-the-order).

## Get recent samples

Some services publish the hashes of their latest samples. `-m` gets these hashes, then downloads the samples:

```sh
malsearch -m -n 10 -o samples                                    # at most 10 samples
malsearch -m -n 10 -o samples --format pe                        # only Windows executables
malsearch -m -n 10 -o samples --format pe --select malwarebazaar # only from Malware Bazaar
```

!!! note "Always set a limit"

    Some feeds list a whole collection, hence thousands of samples. Without `-n`, `malsearch -m` downloads all of them. See [which ones](feeds.md#available-feeds).

From Python, getting the hashes and downloading the samples are two separate steps, so you can review or filter the hashes in between:

```python
from malsearch import download_samples, get_samples_feed

hashes = list(get_samples_feed(config="~/.malsearch.conf", formats=["pe"], n=10))
print("\n".join(hashes))
download_samples(*hashes, config="~/.malsearch.conf", output_dir="samples")
```

See [Feeds and file formats](feeds.md) for what each feed covers.

## Get the unpacked files

[VirusTotal](clients/virustotal.md) and [UnpacMe](clients/unpacme.md) can also provide the files unpacked from a packed sample, each saved under its own hash:

```sh
malsearch <sha256> -u --select unpacme virustotal -o unpacked
```

The other services ignore this option, hence `--select`: otherwise, a service tried earlier could return the sample without its unpacked files.

## See what happens

`-v` shows the services in use, and why each one could not provide the sample:

```console
$ malsearch 594e519ae499312b29433b7dd8a97ff068defcba9755b6d5d00e84c524d67b06 -v
DEBUG:malsearch:clients: malshare
DEBUG:malsearch:trying malshare...
DEBUG:malsearch:594e519ae499312b29433b7dd8a97ff068defcba9755b6d5d00e84c524d67b06 is not known to MalShare
WARNING:malsearch:could not find 594e519ae499312b29433b7dd8a97ff068defcba9755b6d5d00e84c524d67b06
```

| Message | Meaning |
|:--|:--|
| `found <hash> on <service> !` | the sample was downloaded |
| `'<path>' already exists` | the sample was downloaded before, hence skipped |
| `could not find <hash>` | no service could provide the sample |
| `<service> ... and was disabled until <date>` | the service is not used until this date (rate limit or rejected key) |

`malsearch` ends with the exit code `0` even when samples were not found. See [Troubleshooting](troubleshooting.md) for the other messages.

From Python, enable the logs to get the same messages:

```python
import logging

logging.basicConfig(level=logging.INFO)
```

## Ask the services again

The command line remembers for one day that a service does not know a hash. To ask again before that, e.g. for a sample that was just published:

```sh
malsearch <sha256> -o samples --disable-cache
```

## Next steps

- [Examples](examples.md): complete tasks, such as collecting samples every day or recording where each one came from.
- [Python API](api.md): all the functions, arguments and errors.
- [How it works](internals.md): what MalSearch does with a hash, step by step.
