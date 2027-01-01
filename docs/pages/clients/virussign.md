# VirusSign

VirusSign is a commercial malware database. It publishes free sets of samples, grouped per day, in a GitHub repository.

| | |
|:--|:--|
| **Website** | [www.virussign.com](https://www.virussign.com) |
| **API documentation** | None |
| **Name in configuration** | `virussign` |
| **Python class** | `malsearch.VirusSign` |
| **Authentication** | None (public GitHub repository) |
| **Download by** | MD5 |
| **Hash feed** | Yes |
| **Unpacked files (`-u`)** | No |

## Requirements

None. List the client with an empty value (`virussign =`) in the `API keys` section to use it.

In the [configuration file](../configuration.md):

```ini
[API keys]
virussign =
```

## Command line

```sh
# download a sample with VirusSign only
malsearch <md5> --select virussign -o samples

# download the samples of VirusSign's feed with VirusSign only
malsearch -m --select virussign -o samples

# use every configured client except VirusSign
malsearch <md5> --skip virussign -o samples
```

The feed gives the MD5 hashes of all the samples of the repository, not only the latest ones. It does not give their file formats, so it cannot be filtered with `--format`.

## Python

```python
from malsearch import VirusSign

client = VirusSign(output_dir="samples")
client.get_file_by_hash("<md5>")    # saved as samples/<md5>
# accepted hash type: MD5

for h in client.get_malware_feed():
    print(h)
```

The output directory must exist. See the [Python API](../api.md) for the other options and the errors raised.

## Notes

- Only the samples of the [GitHub repository](https://github.com/VirusSign/malware-samples) are available (20 days of April 2025, about 1000 samples). VirusSign's API only provides threat intelligence, and its daily free samples require an account on a separate website: MalSearch does not support them.
- The samples are named after their MD5 hash, hence the other hash types are not supported.
- On first use, MalSearch lists the content of every archive, which only reads their table of contents, and stores the index in the user cache directory (`~/.cache/malsearch/virussign.json` on Linux). Later runs only index the archives that changed.
- A sample is extracted from its archive without downloading the rest of it.
