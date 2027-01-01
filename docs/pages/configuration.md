# Configuration

MalSearch reads the API keys from an INI configuration file, by default `~/.malsearch.conf`. Use another file with `-c` (`--config`) on the command line, or the `config` argument from [Python](api.md).

## Creating the file

The easiest way is to let [`malsearch add-key`](cli/malsearch.md#adding-an-api-key) create the file and add your keys to it. It asks for the key without displaying it:

```console
$ malsearch add-key malwarebazaar
API key for malwarebazaar (not displayed): 
malwarebazaar API key saved in /home/user/.malsearch.conf
```

Run it again for each service you have an account for. One is enough to start.

You can also write the file yourself. Create it with permissions that keep your API keys private:

```sh
touch ~/.malsearch.conf
chmod 600 ~/.malsearch.conf
```

Then add the services you have an account for:

```ini
[API keys]
malwarebazaar = YOUR-KEY
```

Check it by downloading a sample with the debug information, which lists the clients in use:

```sh
malsearch <sha256> -o samples -v
```

## API keys

Each key is set in the `API keys` section, under the client's name in configuration (see [Clients](clients/index.md)). This example lists every service:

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

- Only the clients listed in this section are used. Leave out the services you have no account for.
- [InQuest](clients/inquest.md), [Malware Museum](clients/malwaremuseum.md), [SOREL-20M](clients/sorel20m.md), [theZoo](clients/thezoo.md) and [VirusSign](clients/virussign.md) need no key: list them with an empty value to use them.
- The clients are tried **in the order of this section**, so put first the services you want to query first (e.g. those with the highest limits).
- A client named with `--select` but missing from this section is still tried, and MalSearch warns that its API key is missing.

- If a key contains a `%`, double it (`%%`), as `%` is a special character in this format. `malsearch add-key` does it for you.

!!! warning "Comments are not preserved"

    MalSearch rewrites this file when it disables or re-enables a client, and when you use `malsearch add-key`. Your settings are kept, but comments are lost. It also sets the permissions of the file to `600`.

### Choosing the order

`malsearch add-key` adds new services at the end of the section. Move the lines to change the order.

The order matters most when your accounts have different limits. For instance, this configuration tries the free services first, and only uses the VirusTotal quota for the samples that the others do not have:

```ini
[API keys]
malwarebazaar = YOUR-KEY
malshare = YOUR-KEY
virustotal = YOUR-KEY
```

`--select` does not change this order: `--select virustotal malshare` still tries MalShare first.

### Using several files

Use one file per purpose, for instance to separate a personal account from a professional one, or to use only the services that need no key:

```sh
malsearch -f hashes.txt -c ~/work/malsearch.conf -o samples
```

### Without a file

From Python, the keys can also come from a mounted secret or from environment variables: see [Configuration without a file](api.md#configuration-without-a-file). On your own machine, prefer the configuration file: environment variables leak more easily.

## Disabled clients

When a service hits its rate limit or rejects its API key, MalSearch disables that client for a while. It records this in a `Disabled` section of the same file, with an expiration date (`DD/MM/YYYY HH:MM:SS`), and re-enables the client automatically once that date has passed:

```ini
[Disabled]
virustotal = 27/10/2026 14:05:00
```

You can also add an entry yourself to disable a client temporarily. An entry whose value is not a date disables the client until you remove it:

```ini
[Disabled]
malwarefeed = off
```

To use a client again before its expiration date, for instance after fixing its API key, remove its line from this section.

See [How it works](internals.md#rate-limits-and-disabled-clients) for when a client gets disabled.
