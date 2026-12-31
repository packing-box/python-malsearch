# -*- coding: UTF-8 -*-
import logging
from os import cpu_count

from .clients import *
from .clients import __all__ as _clients
from .clients.__common__ import _valid_format, _valid_hash, HashMismatchError


__all__ = ["download_sample", "download_samples", "get_samples_feed"] + _clients

_CLIENTS_MAP = {n.lower(): globals()[n] for n in _clients}
_MAX_WORKERS = 3 * (cpu_count() or 1)

logger = logging.getLogger("malsearch")


def _check_conf(method):
    def _wrapper(f):
        from functools import wraps
        @wraps(f)
        def _subwrapper(*args, config=None, **kwargs):
            if config is None:
                logger.error("no configuration file provided")
                logger.info(f"you can create one at {config} manually (INI format with section 'API keys')")
            else:
                if isinstance(config, str):
                    config = _valid_conf(config)
                cmap = {n: cls for n, cls in _CLIENTS_MAP.items() if (s := kwargs.get('select')) is None or n in s}
                clients, skipped = [], kwargs.get('skip') or []
                # also consider explicitly selected clients without an API key so that the user gets warned
                for n in (list(config['API keys']) + [n for n in s or [] if n not in config['API keys']]):
                    if n not in cmap.keys() or not hasattr(cmap[n], method):
                        continue
                    if n in skipped:
                        logger.debug(f"{n} skipped")
                        continue
                    if config.has_section("Disabled"):
                        t = config['Disabled'].get(n)
                        if t is not None:
                            import datetime as dt
                            try:
                                if dt.datetime.strptime(t, "%d/%m/%Y %H:%M:%S") < dt.datetime.now():
                                    from contextlib import nullcontext
                                    with kwargs.get('lock') or nullcontext():
                                        config['Disabled'].pop(n)
                                        with open(config.path, 'w') as cfg:
                                            config.write(cfg)
                                else:
                                    logger.warning(f"{n} is disabled until {t}")
                                    continue
                            except ValueError:
                                logger.warning(f"{n} is disabled")
                                continue
                    cls = _CLIENTS_MAP[n]
                    if cls.__base__.__name__ == "API":
                        kwargs['api_key'] = config['API keys'].get(n)
                    clients.append(cls(config=config, **kwargs))
                if len(clients) == 0:
                    logger.warning("no download client available/enabled")
                logger.debug(f"clients: {', '.join(c.name for c in clients)}")
                return f(*args, clients=clients, config=config, **kwargs)
        return _subwrapper
    return _wrapper


def _valid_conf(path):
    from configparser import ConfigParser
    from os.path import exists, expanduser
    path = expanduser(path)
    if not exists(path):
        raise ValueError("configuration file does not exist")
    conf = ConfigParser()
    try:
        conf.read(path)
        conf.path = path
    except:
        raise ValueError("invalid configuration file")
    return conf


def _set_api_key(config, name, key):
    """ Set the API key of a client in the configuration file, only readable and writable by its owner.
    
    :param config: ConfigParser instance, with the path of the configuration file as its attribute "path"
    :param name:   client name, as in the configuration file
    :param key:    API key (empty for the clients that do not need one)
    """
    import datetime as dt
    import os
    if not config.has_section("API keys"):
        config.add_section("API keys")
    config['API keys'][name] = key.replace("%", "%%")  # "%" is special for ConfigParser
    # the client may have been disabled because of its former key ; keep it disabled if the user did it (not a date)
    try:
        dt.datetime.strptime(config.get("Disabled", name, raw=True, fallback=""), "%d/%m/%Y %H:%M:%S")
        config.remove_option("Disabled", name)
    except ValueError:
        pass
    with open(config.path, 'w', opener=lambda p, flags: os.open(p, flags, 0o600)) as f:
        os.chmod(config.path, 0o600)  # also applies to an existing file, before writing the key
        config.write(f)


def _valid_number(n):
    """ Check that the given number of hashes is a positive integer. """
    try:
        if (n := int(n)) >= 1:
            return n
    except (TypeError, ValueError):
        pass
    raise ValueError("number of hashes must be a positive integer")


def _valid_hash_file(path):
    from os.path import exists, expanduser
    path = expanduser(path)
    if not exists(path):
        raise ValueError("hashes file does not exist")
    hashes = []
    with open(path) as f:
        for l in f:
            hashes.append(_valid_hash(l.strip()))
    return hashes


@_check_conf("get_file_by_hash")
def download_sample(hash, config=None, check_hash=True, **kwargs):
    """ Function to download a single sample.
    
    :param hash:       hash of the sample (MD5, SHA1, SHA224, SHA256, SHA384 or SHA512)
    :param config:     path to the configuration file, or ConfigParser instance
    :param check_hash: check that the downloaded content matches the input hash before saving it ; if it does not, the
                        content is discarded and the next client is tried (default: True)
    :return:           the client that found the sample, or None
    """
    from os.path import exists, join
    p = join(kwargs.get('output_dir', "."), hash)
    if exists(p) and not kwargs.get('overwrite'):
        logger.info(f"'{p}' already exists")
        return
    for client in kwargs['clients']:
        logger.debug(f"trying {client.name}...")
        try:
            client.get_file_by_hash(hash)
            if len(getattr(client, "content", "")) > 0:
                logger.info(f"found {hash} on {client.__class__.__name__} !")
                return client
        except AttributeError:
            continue  # not a client for downloading samples (e.g. Maldatabase)
        except HashMismatchError as e:
            logger.warning(e)
        except (HashNotFoundError, ServiceUnavailable, ValueError) as e:
            logger.debug(e)
        except Exception as e:
            logger.exception(e)
    logger.warning(f"could not find {hash}")


def download_samples(*hashes, max_workers=_MAX_WORKERS, check_hash=True, **kwargs):
    """ Threaded function to download samples from hashes in parallel (see download_sample for check_hash). """
    kwargs['check_hash'] = check_hash
    from concurrent.futures import as_completed, ThreadPoolExecutor as Pool
    from threading import Lock
    try:
        from tqdm import tqdm
        TQDM = True
    except ImportError:
        TQDM = False
    kwargs['lock'] = Lock()
    if len(hashes) == 0:
        return
    elif len(hashes) == 1:
        download_sample(hashes[0].lower(), **kwargs)
    else:
        with Pool(max_workers=max_workers) as executor:
            tasks = []
            for h in hashes:
                tasks.append(executor.submit(download_sample, h.lower(), **kwargs))
            for task in (tqdm(as_completed(tasks), total=len(hashes)) if TQDM else as_completed(tasks)):
                task.result()


@_check_conf("get_malware_feed")
def get_samples_feed(config=None, formats=None, n=None, **kwargs):
    """ Generator of the distinct hashes from the feeds of the configured clients, in the order of the clients.
    
    :param config:  path to the configuration file, or ConfigParser instance
    :param formats: list of normalized file formats (e.g. ["pe", "elf"]) to keep ; when set, the entries with another
                     or an unknown file format are left out, and so are the clients whose feed can be filtered on none
                     of these formats (default: None, that is, all the entries)
    :param max_lookups: maximum number of entries per feed whose file format is looked up with another request to the
                         service, for the feeds that do not give it but can look it up (e.g. MetaDefender) ; only with
                         formats (default: 100)
    :param n:       maximum number of hashes to yield ; the next clients are not queried once it is reached (default:
                     None, that is, all the hashes)
    """
    formats = [_valid_format(f) for f in formats or []]
    n = None if n is None else _valid_number(n)
    count, seen = 0, set()
    for client in kwargs['clients']:
        if n is not None and count >= n:
            break
        if len(formats) > 0 and not client._feed_supports(formats):
            logger.warning(f"{client.name} skipped (its feed cannot be filtered on {', '.join(formats)})")
            continue
        logger.debug(f"trying {client.name}...")
        try:
            for h in client.get_malware_feed():
                # the same sample is often published by several feeds
                if h.lower() in seen:
                    continue
                seen.add(h.lower())
                yield h
                count += 1
                if n is not None and count >= n:
                    break
        except ServiceUnavailable as e:
            logger.debug(e)
        except Exception as e:
            logger.exception(e)
    logger.info(f"got {count} hashes")

