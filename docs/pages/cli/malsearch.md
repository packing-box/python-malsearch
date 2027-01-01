# `malsearch`

`malsearch` downloads samples by hash, from the command line arguments, from a file or from the hash feeds of the services.

```sh
malsearch [sample_hash ...] [-f FILE] [-m] [--format FORMAT ...] [--max-lookups N] [-n N] [-c CONFIG] [-o DIR] [--select NAME ... | --skip NAME ...] [-u] [--disable-cache] [--no-check-hash] [-v]
```

## Options

| Option | Description |
|:--|:--|
| `sample_hash` | hashes to download (MD5, SHA1, SHA224, SHA256, SHA384 or SHA512) |
| `-f`, `--from-file FILE` | read hashes from a file (one per line) |
| `-m`, `--from-malware-feed` | get hashes from the hash feeds of the services |
| `--format FORMAT [FORMAT ...]` | only keep the feed entries of the given [file formats](../api.md#file-formats) (`pe`, `elf`, `macho`, `apk`, `dex`, `jar`, `msi`, `pdf`, `office`, `script`, `archive`, `html`, `lnk`); with `-m` only |
| `--max-lookups N` | look up the file format of at most `N` entries per feed that does not give it ([MetaDefender](../clients/metadefender.md)), one request per entry; with `--format` only (default: `100`) |
| `-n`, `--number N` | only take the first `N` distinct hashes from the feeds, after the `--format` filter; with `-m` only |
| `-c`, `--config FILE` | INI [configuration file](../configuration.md) (default: `~/.malsearch.conf`) |
| `-o`, `--output-dir DIR` | output directory for downloaded samples, created if needed (default: `.`) |
| `--select NAME [NAME ...]` | only use the given clients |
| `--skip NAME [NAME ...]` | do not use the given clients |
| `-u`, `--unpacked` | also download the unpacked versions of a packed sample ([VirusTotal](../clients/virustotal.md), [UnpacMe](../clients/unpacme.md)) |
| `--disable-cache` | disable the requests cache ("not found" answers are otherwise cached for one day) |
| `--no-check-hash` | save the downloaded samples without checking that they match their hashes |
| `-v`, `--verbose` | display debug information |
| `-h`, `--help` | show the help message and exit |

The hashes from the arguments, from `-f` and from `-m` are combined. `--select`, `--skip` and `--format` take all the values that follow them: put the hashes **before** them. `--select` and `--skip` cannot be used together.

```sh
malsearch <sha256> --select malshare     # correct
malsearch --select malshare <sha256>     # wrong: the hash is taken for a client name
```

The file given to `-f` must contain one hash per line and nothing else: `malsearch` rejects a file with blank lines or comments. The hashes can be of different types:

```text
2037f9b7dd268eef7d2e950b27c6cf80e3ba692d262c785ab67b04dc71c99bf9
44d88612fea8a8f36de82e1278abb02f
```

## Adding an API key

`malsearch add-key` sets the API key of a service in the [configuration file](../configuration.md), without having to edit it:

```console
$ malsearch add-key virustotal
API key for virustotal (not displayed): 
virustotal API key saved in /home/user/.malsearch.conf
```

```sh
malsearch add-key [CLIENT] [-c CONFIG]
```

- The key is typed or pasted at a prompt that does not display it. It cannot be given as an argument, so it ends up neither in your shell history nor in the list of processes.
- Without `CLIENT`, the command lists the client names and asks for one, with completion on <kbd>Tab</kbd> (not on Windows).
- The configuration file is created if needed, and its permissions are set to `600`. The key itself is stored unencrypted.
- If the service already has a key, the command asks before replacing it. If MalSearch had temporarily disabled the client, the client is enabled again.
- [InQuest](../clients/inquest.md), [Malware Museum](../clients/malwaremuseum.md), [SOREL-20M](../clients/sorel20m.md), [theZoo](../clients/thezoo.md) and [VirusSign](../clients/virussign.md) need no key: the command only adds them to the file.

## Shell completion

The client names of `add-key`, `--select` and `--skip`, the formats of `--format` and the option names can be completed with <kbd>Tab</kbd>. For Bash, add this line to `~/.bashrc` (for Zsh, to `~/.zshrc`, after `compinit`), then open a new terminal:

```sh
eval "$(register-python-argcomplete malsearch)"
```

```console
$ malsearch add-key virus<Tab><Tab>
virusshare  virustotal
```

`register-python-argcomplete` comes with [`argcomplete`](https://kislyuk.github.io/argcomplete/), which is installed with MalSearch. If you installed MalSearch with `pipx`, run `pipx install argcomplete` to get this command. Its documentation covers the other shells.

## Examples

Download a sample to the current directory:

```sh
malsearch 2037f9b7dd268eef7d2e950b27c6cf80e3ba692d262c785ab67b04dc71c99bf9
```

Download it to the `samples` folder, only querying Malware Bazaar and VirusTotal:

```sh
malsearch 2037f9b7dd268eef7d2e950b27c6cf80e3ba692d262c785ab67b04dc71c99bf9 -o samples --select malwarebazaar virustotal
```

Download every hash of a list (one per line), without the requests cache:

```sh
malsearch -f hashes.txt -o samples --disable-cache
```

Download the latest samples published by the hash feeds of all the configured services:

```sh
malsearch -m -o samples
```

`--select` and `--skip` apply to both the feeds and the downloads. For instance, this only takes the hashes of the MalShare feed and only downloads them from MalShare:

```sh
malsearch -m -o samples --select malshare
```

Only download the Windows and Linux executables published by the feeds (the feeds that cannot be filtered on these formats are skipped):

```sh
malsearch -m -o samples --format pe elf
```

Only download 10 samples from the feeds, taken in the order of the `API keys` section of the configuration file (fewer if the feeds publish fewer):

```sh
malsearch -m -n 10 -o samples
```

Download a packed sample and its unpacked files from VirusTotal:

```sh
malsearch 094fd325049b8a9cf6d3e5ef2a6d4cc6a567d7d49c35f8bb8dd9e3c6acf3d78d -u -o samples --select virustotal
```

Use another configuration file and show what happens:

```sh
malsearch -f hashes.txt -c ~/work/malsearch.conf -o samples -v
```

See [Examples](../examples.md) for complete tasks, and each [client's page](../clients/index.md) for examples specific to a service.

## Output

- Each sample is saved under its hash as the filename (lowercase), with permissions `600`.
- A sample that already exists in the output directory is skipped.
- Several hashes are downloaded in parallel, with a progress bar if [`tqdm`](https://pypi.org/project/tqdm/) is installed.
- MalSearch logs which service returned each sample, and warns about the hashes that no service could provide.

For instance, with three hashes of which one was downloaded before and one is unknown to MalShare (hashes shortened here):

```console
$ malsearch -f hashes.txt -o samples --select malshare
INFO:malsearch:'samples/76399679...' already exists
WARNING:malsearch:could not find 594e519a...
INFO:malsearch:found a4f7a1cb... on MalShare !
```

## Exit code

| Code | Meaning |
|:--|:--|
| `0` | the command ran to its end, **even if some samples were not found** |
| `1` | unexpected error (e.g. no `API keys` section in the configuration file) |
| `2` | invalid arguments, hash, list of hashes or configuration file; nothing was downloaded |

In a script, check that the expected files exist rather than the exit code: see how to [list the missing samples](../examples.md#list-the-samples-that-were-not-found). For the error messages, see [Troubleshooting](../troubleshooting.md).
