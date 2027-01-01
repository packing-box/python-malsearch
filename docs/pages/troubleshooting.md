# Troubleshooting

Start by running the command again with `-v` (`--verbose`). It shows the clients in use and the reason why each one failed:

```console
$ malsearch 594e519ae499312b29433b7dd8a97ff068defcba9755b6d5d00e84c524d67b06 -v
DEBUG:malsearch:clients: malshare
DEBUG:malsearch:trying malshare...
DEBUG:malsearch:594e519ae499312b29433b7dd8a97ff068defcba9755b6d5d00e84c524d67b06 is not known to MalShare
WARNING:malsearch:could not find 594e519ae499312b29433b7dd8a97ff068defcba9755b6d5d00e84c524d67b06
```

## The command stops immediately

These errors come from the arguments, before any request is sent:

| Message | Cause and solution |
|:--|:--|
| `argument -c/--config: invalid _valid_conf value` | The configuration file does not exist or is not a valid INI file. [Create it](configuration.md#creating-the-file), and check that the keys come after an `[API keys]` line. |
| `argument sample_hash: invalid _valid_hash value` | The value is not a hexadecimal MD5, SHA1, SHA224, SHA256, SHA384 or SHA512 hash. |
| `argument -f/--from-file: invalid _valid_hash_file value` | The file does not exist, or one of its lines is not a hash. Blank lines and comments are not allowed: see how to [clean up a list](examples.md#download-the-samples-of-a-threat-report). |
| `unrecognized arguments: <hash>` | The hash comes after another option that follows `--select`, `--skip` or `--format`. Put the hashes first. |
| `KeyError: 'API keys'` | The configuration file has no `[API keys]` section. The name is case-sensitive. |
| `InterpolationSyntaxError: '%' must be followed by '%' or '('` | An API key contains a `%`. Double it (`%%`) in the configuration file, or set the key with `malsearch add-key`. |

## No client is available

`no download client available/enabled` means that no client is left to try. Check that:

- the service is listed in the `[API keys]` section, under its [name in configuration](clients/index.md) (e.g. `malwarebazaar`, not `malware-bazaar`);
- the names given to `--select` are spelled correctly: unknown names are ignored;
- the service is not in the `[Disabled]` section;
- the service can download samples: [Maldatabase](clients/maldatabase.md) only provides a feed.

## Nothing to download

`nothing to download` means that `malsearch` got no hash: none was given, or the feeds returned none. It also happens when a hash is placed right after `--select` or `--skip`, as it is then taken for a client name. Put the hashes before these options.

## A client is disabled

```text
WARNING:malsearch:virustotal rejected the API key (401 - Unauthorized) and was disabled until 31/12/2026 15:06:26 ; check out your API key ; server said: Wrong API key
```

- **`rejected the API key`**: the key is wrong or expired, or your account is not allowed to download samples. Several services only allow it with a paid or vetted account: see the "Requirements" section of the [client's page](clients/index.md).
- **`hit its rate limit or quota`**: wait until the given date, or use other services in the meantime.

To fix a key, run [`malsearch add-key <client>`](cli/malsearch.md#adding-an-api-key), which also enables the client again. If you edit the file yourself instead, remove the client's line from the `[Disabled]` section of the configuration file.

## A sample is not found

`could not find <hash>` means that none of the clients could provide the sample, not necessarily that they do not know it. With `-v`, look at the reason for each client:

| Message | Meaning |
|:--|:--|
| `is not known to <service>` | The service does not have this sample. This answer may come from the [cache](internals.md#requests-cache), for up to one day: use `--disable-cache` to ask again. |
| `hash type not supported` | The service cannot search for this type of hash. Use the SHA256 if you have it: every service that provides downloads accepts it, except [VirusSign](clients/virussign.md) and [VXVault](clients/vxvault.md), which only accept the MD5. |
| `seems to be currently unavailable (...)` | The service failed, has no API key or is disabled. The reason is in brackets. |
| `served content that does not match <hash>` | The downloaded file is not the requested sample, so it was not saved. To save it anyway, use `--no-check-hash`. |

## A feed returns nothing, or an unexpected number of hashes

- **`skipped (its feed cannot be filtered on ...)`**: this service cannot tell the [file formats](feeds.md#file-formats) given with `--format`. Remove the option or choose another service.
- **`left out N feed entries without file format`**: their format is unknown. If the message mentions a limit on lookups, raise it with `--max-lookups`.
- **Many more hashes than expected**: some feeds list a [whole collection](feeds.md#available-feeds). Limit the number of hashes with `-n`, or leave these services out with `--skip`.
- **Fewer hashes than `-n`**: most feeds only cover a fixed period, such as the past hour for Malware Bazaar. Add more services, or try again later.

## The samples are not where I expect them

- From Python, the output directory must exist. Otherwise, MalSearch logs a `FileNotFoundError` and does not save the sample.
- `'<path>' already exists` means that the sample was downloaded before, so it is not downloaded again.
- An antivirus may delete the samples as soon as they are written. Use an isolated machine, or a folder that the antivirus does not scan.

## Still stuck?

Open an [issue](https://github.com/packing-box/python-malsearch/issues) with the exact command and its output with `-v`. MalSearch does not log your API keys, but check the output before you post it.
