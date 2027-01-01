# Examples

This page shows complete tasks, from the command line and from Python. For the basics, see [Usage](usage.md). It assumes that your API keys are set in `~/.malsearch.conf` (see [Configuration](configuration.md)). For the full list of options, see [`malsearch`](cli/malsearch.md) and the [Python API](api.md).

!!! warning "Live malware"

    Most of these examples download **live malware**. Run them in an isolated environment, such as a dedicated virtual machine: see [Handling samples safely](safety.md).

## Download the samples of a threat report

Reports often list their indicators in the middle of other text. Extract the SHA256 hashes into a file, one per line, then download them:

```sh
grep -Eow '[0-9a-fA-F]{64}' report.txt | sort -u > hashes.txt
malsearch -f hashes.txt -o samples
```

The file given to `-f` can only contain hashes: a blank line, a comment or an invalid hash makes `malsearch` stop before downloading anything. The `grep` command above also cleans up such a file.

## List the samples that were not found

`malsearch` ends with the exit code `0` even if some samples were not found, so check the output directory instead. Files are named after the lowercase hash:

```bash
while read -r h; do
    [ -f "samples/${h,,}" ] || echo "$h"
done < hashes.txt > missing.txt
```

You can run `malsearch -f missing.txt -o samples` again later: "not found" answers are cached for one day, so add `--disable-cache` to ask the services again before that.

## Review a feed before downloading it

`malsearch -m` downloads the samples straight away. To look at the hashes first, get them from Python:

```python
from malsearch import get_samples_feed

with open("hashes.txt", "w") as f:
    for h in get_samples_feed(config="~/.malsearch.conf", formats=["pe"], n=100, skip=["malwarefeed"]):
        f.write(h + "\n")
```

Edit `hashes.txt` as needed, then download what is left:

```sh
malsearch -f hashes.txt -o samples
```

## Collect recent samples every day

This downloads at most 50 recent Windows executables from Malware Bazaar into a folder named after the date:

```sh
malsearch -m -n 50 --format pe --select malwarebazaar -o "samples/$(date +%F)"
```

To run it every day at 6:00, add it to your crontab. In a crontab, `%` must be escaped, and absolute paths are safer:

```text
0 6 * * * /path/to/malsearch -m -n 50 --format pe --select malwarebazaar -o "/data/samples/$(date +\%F)" >> /data/malsearch.log 2>&1
```

## Take hashes from one service and samples from others

On the command line, `--select` applies to both the feeds and the downloads. From Python, each step can use its own clients. For instance, this takes the hashes from URLhaus and downloads the samples from Malware Bazaar or MalShare:

```python
import os
from malsearch import download_samples, get_samples_feed

CONFIG = "~/.malsearch.conf"

os.makedirs("samples", exist_ok=True)
hashes = list(get_samples_feed(config=CONFIG, select=["urlhaus"], n=20))
download_samples(*hashes, config=CONFIG, output_dir="samples", select=["malwarebazaar", "malshare"])
```

## Record which service provided each sample

`download_sample` returns the client that found the sample, or `None`. This writes a CSV file with the source and the size of each sample:

```python
import csv
import os
from malsearch import download_sample

os.makedirs("samples", exist_ok=True)
with open("hashes.txt") as f:
    hashes = [line.strip().lower() for line in f if line.strip()]

with open("sources.csv", "w", newline="") as f:
    writer = csv.writer(f)
    writer.writerow(["hash", "source", "size"])
    for h in hashes:
        # overwrite=True: otherwise, None is also returned for the samples that were already downloaded
        client = download_sample(h, config="~/.malsearch.conf", output_dir="samples", overwrite=True)
        writer.writerow([h, client.name, len(client.content)] if client else [h, "", ""])
```

## Analyze a sample without keeping it

A client always writes the sample to its output directory, but its content is also available in memory. Use a temporary directory to leave nothing behind:

```python
import os
from tempfile import TemporaryDirectory
from malsearch import MalwareBazaar

with TemporaryDirectory() as tmp:
    client = MalwareBazaar(api_key=os.environ["MALWAREBAZAAR_KEY"], output_dir=tmp)
    client.get_file_by_hash("<sha256>")
    data = client.content

print(f"{len(data)} bytes, starting with {data[:4]!r}")
```

The API key comes from an environment variable here, as a client used on its own needs no configuration file. Mind the [risks of environment variables](api.md#configuration-without-a-file).

## Compare a packed sample with its unpacked files

With `-u`, VirusTotal and UnpacMe also provide the unpacked files of a sample. All the files are saved under their own hashes, so use a separate folder per sample to know which ones belong together:

```sh
h=<sha256>
malsearch "$h" -u --select unpacme virustotal -o "unpacked/$h"
ls -l "unpacked/$h"
```

The first client that returns the sample is the only one used: MalSearch does not merge the unpacked files of both services.

## Use MalSearch without any account

Five services need no API key: [InQuest](clients/inquest.md) (mostly documents and scripts), [Malware Museum](clients/malwaremuseum.md) (MS-DOS viruses), [SOREL-20M](clients/sorel20m.md) (Windows executables, by SHA256), [theZoo](clients/thezoo.md) and [VirusSign](clients/virussign.md) (by MD5). List them with an empty value in a separate configuration file:

```ini
[API keys]
sorel20m =
inquest =
virussign =
malwaremuseum =
thezoo =
```

```sh
malsearch <sha256> -c nokey.conf -o samples
```

The services are tried in this order, which leaves theZoo for the end, as its first use downloads about 420 MB to build its index.

## Share samples safely

Put the samples in an encrypted archive so that they cannot be opened by mistake or removed by an antivirus. The usual password for malware samples is `infected`:

```sh
zip -r -P infected samples.zip samples/
```
