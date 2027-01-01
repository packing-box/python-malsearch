# InQuest

InQuest's malware-samples is a GitHub repository of the malware samples studied in InQuest's publications, mostly malicious documents, scripts and their payloads.

| | |
|:--|:--|
| **Website** | [github.com/InQuest/malware-samples](https://github.com/InQuest/malware-samples) |
| **API documentation** | None |
| **Name in configuration** | `inquest` |
| **Python class** | `malsearch.InQuest` |
| **Authentication** | None (public GitHub repository) |
| **Download by** | MD5, SHA1, SHA256 |
| **Hash feed** | Yes |
| **Unpacked files (`-u`)** | No |

## Requirements

None. List the client with an empty value (`inquest =`) in the `API keys` section to use it.

In the [configuration file](../configuration.md):

```ini
[API keys]
inquest =
```

## Command line

```sh
# download a sample with InQuest only
malsearch <sha256> --select inquest -o samples

# download the samples of InQuest's feed with InQuest only
malsearch -m --select inquest -o samples

# use every configured client except InQuest
malsearch <sha256> --skip inquest -o samples
```

The feed gives the hashes of all the samples of the repository, not only the latest ones. It does not give their file formats, so it cannot be filtered with `--format`.

## Python

```python
from malsearch import InQuest

client = InQuest(output_dir="samples")
client.get_file_by_hash("<sha256>")    # saved as samples/<sha256>
# accepted hash types: MD5, SHA1, SHA256

for h in client.get_malware_feed():
    print(h)
```

The output directory must exist. See the [Python API](../api.md) for the other options and the errors raised.

## Notes

- MalSearch finds the samples from the hash in their file names. Most of them are named after their SHA256 hash, hence can only be found by SHA256; the few ones named after another hash can only be found by that hash.
- The files that are not named after a hash are not available, and those only derived from a sample (e.g. `.report` or `.macrosheet`) are left out.
- On first use in a process, MalSearch lists the whole repository tree with one request to the GitHub API, which allows 60 requests per hour without a token.
