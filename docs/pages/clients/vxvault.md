# VXVault

VXVault is a collection of malware samples found on the Web, mostly Windows and Linux executables.

| | |
|:--|:--|
| **Website** | [vxvault.net](http://vxvault.net) |
| **API documentation** | None |
| **Name in configuration** | `vxvault` |
| **Python class** | `malsearch.VXVault` |
| **Authentication** | Username and password, sent in the `Authorization: Basic <credentials>` header |
| **Download by** | MD5 |
| **Hash feed** | Yes |
| **Unpacked files (`-u`)** | No |

## Requirements

The username and password that VXVault asks for downloading files, set as the `vxvault` key in the form `username:password`.

In the [configuration file](../configuration.md):

```ini
[API keys]
vxvault = USERNAME:PASSWORD
```

## Command line

```sh
# download a sample with VXVault only
malsearch <md5> --select vxvault -o samples

# download the samples of VXVault's feed with VXVault only
malsearch -m --select vxvault -o samples

# use every configured client except VXVault
malsearch <md5> --skip vxvault -o samples
```

The feed gives the MD5 hashes of the latest 100 samples. It does not give their file formats, so it cannot be filtered with `--format`.

## Python

```python
from malsearch import VXVault

client = VXVault(api_key="USERNAME:PASSWORD", output_dir="samples")
client.get_file_by_hash("<md5>")    # saved as samples/<md5>
# accepted hash type: MD5

for h in client.get_malware_feed():
    print(h)
```

The output directory must exist. See the [Python API](../api.md) for the other options and the errors raised.

## Notes

- VXVault is not available through HTTPS: the credentials and the samples are sent **unencrypted**. Do not use a password that you use elsewhere.
- VXVault only indexes its samples by MD5, hence the other hash types are not supported.
