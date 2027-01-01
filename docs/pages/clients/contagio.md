# Contagio

Contagio is a blog by Mila Parkour that publishes collections of malware samples, mostly by threat actor or campaign, in password-protected archives.

| | |
|:--|:--|
| **Website** | [contagiodump.blogspot.com](https://contagiodump.blogspot.com) |
| **API documentation** | None |
| **Name in configuration** | `contagio` |
| **Python class** | `malsearch.Contagio` |
| **Authentication** | Password scheme of the archives, only used locally (public storage) |
| **Download by** | MD5, SHA1, SHA256 |
| **Hash feed** | Yes |
| **Unpacked files (`-u`)** | No |

## Requirements

The password scheme of the archives, which Contagio's author gives by email on request (see the [blog](https://contagiodump.blogspot.com)). Set it as the `contagio` key, with these placeholders for the parts that depend on the archive:

| Placeholder | Replaced by |
|:--|:--|
| `{name}` | the name of the archive, without the `.zip` extension |
| `{last}` | the last character of this name |

For instance, with the key `example-{last}`, the password of `Some_Samples.zip` is `example-s`. A key without placeholder is used as is for every archive.

In the [configuration file](../configuration.md):

```ini
[API keys]
contagio = YOUR-PASSWORD-SCHEME
```

## Command line

```sh
# download a sample with Contagio only
malsearch <sha256> --select contagio -o samples

# download the samples of Contagio's feed with Contagio only
malsearch -m --select contagio -o samples

# use every configured client except Contagio
malsearch <sha256> --skip contagio -o samples
```

The feed gives the hashes of all the samples of the collection, as found in the file names, not only the latest ones. It does not give their file formats, so it cannot be filtered with `--format`.

## Python

```python
from malsearch import Contagio

client = Contagio(api_key="YOUR-PASSWORD-SCHEME", output_dir="samples")
client.get_file_by_hash("<sha256>")    # saved as samples/<sha256>
# accepted hash types: MD5, SHA1, SHA256

for h in client.get_malware_feed():
    print(h)
```

The output directory must exist. See the [Python API](../api.md) for the other options and the errors raised.

## Notes

- On first use, MalSearch lists the content of every archive of Contagio's public storage (about 70 archives, 5 GB in total) to find the samples whose file name contains their hash. This only reads the table of contents of the archives, which takes less than a minute, and the index is then stored in the user cache directory (`~/.cache/malsearch/contagio.json` on Linux). Later runs only index the archives that changed.
- A sample is extracted from its archive without downloading the rest of it.
- The samples whose file name does not contain a hash (about a quarter of the files) are not available, nor are the archives hosted elsewhere (Dropbox, MediaFire), which older posts link to.
- Some archives may not follow the password scheme. If one cannot be decrypted, MalSearch tries the next client; use `-v` to see the name of the archive.
