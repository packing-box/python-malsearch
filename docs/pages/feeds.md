# Feeds and file formats

Some services publish the hashes of their samples in a feed. MalSearch can take the hashes from these feeds, keep those of some file formats, and download the samples.

```sh
malsearch -m -n 10 --format pe -o samples
```

```python
from malsearch import get_samples_feed

for h in get_samples_feed(config="~/.malsearch.conf", formats=["pe"], n=10):
    print(h)
```

On the command line, `-m` gets the hashes, then downloads the samples. From Python, `get_samples_feed` only gives the hashes: pass them to [`download_samples`](api.md#download_samples).

## Available feeds

Some feeds only give **recent** samples:

| Service | Hashes | Covers | `--format` |
|:--|:--|:--|:--:|
| [Hybrid Analysis](clients/hybridanalysis.md) | SHA256 | the last 250 reports of the past 24 hours | ✓ |
| [Maldatabase](clients/maldatabase.md) | SHA256 | the latest hashes published by the service, without downloads | ✓ |
| [MalShare](clients/malshare.md) | SHA256 | the past 24 hours | ✓ |
| [Malware Bazaar](clients/malwarebazaar.md) | SHA256 | the past 60 minutes, or the latest samples of each file type with `--format` | ✓ |
| [MetaDefender](clients/metadefender.md) | SHA256 | the infected files of the last 30 days | ✓ (100 lookups) |
| [UnpacMe](clients/unpacme.md) | SHA256 | the latest page of unpacked samples | |
| [URLhaus](clients/urlhaus.md) | SHA256 | the past 3 days, at most 1000 payloads | ✓ |
| [VXVault](clients/vxvault.md) | MD5 | the latest 100 samples | |

The others list a **whole collection**, always the same as long as it does not change:

| Service | Hashes | Number of samples | `--format` |
|:--|:--|:--|:--:|
| [Contagio](clients/contagio.md) | as in the file names | about 1500 | |
| [InQuest](clients/inquest.md) | as in the file names | about 350 | |
| [Malware Museum](clients/malwaremuseum.md) | SHA256 | about 80 | |
| [Malware-Feed](clients/malwarefeed.md) | SHA256 | about 600 | |
| [theZoo](clients/thezoo.md) | SHA256 | every indexed sample | ✓ |
| [VirusSign](clients/virussign.md) | MD5 | about 1000 | |

!!! warning "Whole collections"

    If one of these services is configured, `malsearch -m` without `-n` downloads its whole collection. To only get recent samples, leave them out:

    ```sh
    malsearch -m -o samples --skip contagio inquest malwarefeed malwaremuseum thezoo virussign
    ```

## How the hashes are taken

- The feeds are read one after the other, in the order of the `API keys` section of the [configuration file](configuration.md#choosing-the-order). With `-n`, MalSearch stops as soon as it has enough hashes: with a low number, they may all come from the first feed. Use `--select` to take them from another one.
- A hash published by several feeds is only taken once. This only works for the same type of hash: a sample given by its MD5 in one feed and by its SHA256 in another one counts twice.
- `-n` is a maximum. The feeds may give fewer hashes, and a sample may not be available for download.
- The samples are then searched on **all** the selected services, not only on the one that published the hash.

## File formats

`--format` (or `formats` in Python) takes one or several of the following normalized file formats, which MalSearch maps to the way each service names them (file types, extensions, MIME types or libmagic descriptions):

| Format | Samples |
|:--|:--|
| `pe` | Windows executables and libraries (EXE, DLL, SYS, SCR, ...) |
| `elf` | Linux and Unix executables and shared libraries |
| `macho` | macOS executables and libraries |
| `apk` | Android packages |
| `dex` | Dalvik executables |
| `jar` | Java archives and classes |
| `msi` | Windows Installer packages |
| `pdf` | PDF documents |
| `office` | Office documents (DOC, DOCX, XLS, XLSX, PPT, PPTX, RTF, OneNote) |
| `script` | scripts (JavaScript, VBScript, PowerShell, batch, shell, HTA, Python, ...) |
| `archive` | archives and disk images (ZIP, RAR, 7z, GZIP, TAR, CAB, ISO, ...) |
| `html` | HTML pages |
| `lnk` | Windows shortcuts |

## How feeds are filtered

A feed can be filtered in two ways:

- **by the service**, which then only returns samples of the requested file types, without downloading them. Each format is mapped to the file types of the service's API, with one request per file type:

    | Service | Query | File types per format |
    |:--|:--|:--|
    | [Malware Bazaar](clients/malwarebazaar.md) | `get_file_type` (latest samples, 100 per file type by default, `n` if set, at most 1000) | `pe`: `exe`, `dll`; `elf`: `elf`; `macho`: `macho`; `apk`: `apk`; `dex`: `dex`; `jar`: `jar`; `msi`: `msi`; `pdf`: `pdf`; `office`: `doc`, `docx`, `xls`, `xlsx`, `ppt`, `pptx`, `rtf`, `one`; `script`: `js`, `vbs`, `ps1`, `bat`, `sh`, `hta`; `archive`: `zip`, `rar`, `7z`, `gz`, `iso`, `lzh`; `html`: `html`; `lnk`: `lnk` |
    | [MalShare](clients/malshare.md) | `type` (past 24 hours) | `pe`: `PE32`, `PE32+`; `elf`: `ELF`; `pdf`: `PDF`; `archive`: `Zip`; `html`: `HTML` |

    Malware Bazaar's results of all the file types are merged, from the most recent sample.

- **by MalSearch**, from the file format of each sample, either given by the feed or determined by MalSearch:

    | Service | Source of the file format |
    |:--|:--|
    | [Hybrid Analysis](clients/hybridanalysis.md), [Maldatabase](clients/maldatabase.md), [URLhaus](clients/urlhaus.md) | the file type that the feed gives for each sample |
    | [theZoo](clients/thezoo.md) | the content of each sample (its magic bytes), read while indexing theZoo's archives, hence at no extra cost |
    | [MetaDefender](clients/metadefender.md) | a hash lookup (`hash/{sha256}`) for each sample, as the feed does not give the file type; each lookup is one request, counted against the lookup limit of the API key, hence at most `max_lookups` lookups per run (`--max-lookups` on the command line, 100 by default) |

    The entries whose file format remains unknown (e.g. beyond `max_lookups`, or not recognized from the magic bytes, such as MSI packages) are left out, with a warning.

The file format of a sample cannot be obtained from the HTTP headers of the download links (e.g. with a `HEAD` request): the services serve samples as `application/octet-stream` or in ZIP archives, under their hashes, without any extension that would reveal it.

When `formats` is set, `get_samples_feed` skips the clients that can filter on none of the requested formats (e.g. MalShare for `apk`), with a warning, and without querying them.
