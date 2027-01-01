# Handling samples safely

The samples are **live malware**. This page explains what MalSearch does to limit the risks, what it does not do, and how to handle the files afterwards.

## What MalSearch does

- **It never runs a sample.** It only downloads files, decrypts and extracts archives in memory, and computes hashes.
- **It never makes a sample executable.** Files are created with permissions `600`: only their owner can read and write them.
- **It uses neutral names.** A sample is saved under its hash, without extension, so double-clicking it does not open it with its usual application.
- **It checks what it receives.** A file that does not match the requested hash is not saved, unless you disable this check.

## What MalSearch does not do

- **It does not isolate anything.** The samples are saved decrypted, in the folder that you choose.
- **It does not tell whether a file is malicious.** Repositories also hold harmless files, such as decoys or legitimate tools used in an attack.
- **It does not hide your requests.** The services see your IP address, your account and the hashes that you ask for.

!!! warning "Permissions are not a protection on Windows"

    The permissions `600` have no such effect on Windows, and do not prevent a script or a document from being opened by an interpreter or an application on any system.

## Preparing an environment

1. Use a dedicated virtual machine, without shared folders nor shared clipboard, and take a snapshot before you start.
2. Download the samples, then cut the network of the machine before analyzing them.
3. Do not store any credentials on it other than the API keys that MalSearch needs, preferably from accounts with limited rights.
4. Restore the snapshot afterwards.

An antivirus may delete the samples as soon as they are written. Exclude the output folder from its scans **in the isolated machine only**.

## Moving and sharing samples

Never send a sample as is. Put it in an encrypted archive, usually with the password `infected`, so that it cannot be opened by mistake: see [Share samples safely](examples.md#share-samples-safely). This is a convention, not a secret, and ZIP archives show the names of their files without the password.

Check the terms of each service before sharing its samples: some do not allow redistributing them.

## Confidential hashes

Searching for a hash tells the service that you are interested in this file. If it comes from an ongoing investigation, limit the services that are asked:

```sh
malsearch <sha256> -o samples --select malshare
```

The services that are indexed locally ([Contagio](clients/contagio.md), [InQuest](clients/inquest.md), [Malware Museum](clients/malwaremuseum.md), [theZoo](clients/thezoo.md) and [VirusSign](clients/virussign.md)) never receive the hash itself: it is searched on your machine, and a file is only requested if it is found (see [Local indexes](internals.md#local-indexes)).

## API keys

- The keys are stored **unencrypted** in the configuration file. MalSearch sets its permissions to `600` whenever it writes it. If you created it yourself, run `chmod 600 ~/.malsearch.conf`.
- Do not commit this file to a repository, nor include it in the image of a container. Mount it as a secret instead. Environment variables are possible too, but leak more easily: see [Configuration without a file](api.md#configuration-without-a-file).
- MalSearch does not log the keys, and `malsearch add-key` does not display them.
- [VXVault](clients/vxvault.md) is only available through HTTP: its username and password are sent unencrypted.

## Cleaning up

MalSearch leaves files in these locations only (on Linux):

| Location | Content |
|:--|:--|
| the output folder | the samples |
| `~/.malsearch.conf` | the API keys and the disabled clients |
| `~/.cache/malsearch.sqlite` | the "not found" answers of the services (command line only); no samples |
| `~/.cache/malsearch/` | the [local indexes](internals.md#local-indexes): hashes and archive names, no samples |

The caches can be deleted at any time: MalSearch builds them again when needed.
