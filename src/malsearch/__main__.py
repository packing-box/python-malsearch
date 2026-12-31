# -*- coding: UTF-8 -*-
# PYTHON_ARGCOMPLETE_OK
from .__info__ import __author__, __copyright__, __email__, __license__, __source__, __version__


def _add_key(args=None):
    """ Command for setting the API key of a client, which is only asked interactively so that it ends up neither on
         the screen nor in the shell history nor in the list of processes. """
    from argparse import ArgumentParser
    from configparser import ConfigParser
    from getpass import getpass
    from os.path import exists, expanduser
    from .__init__ import _CLIENTS_MAP, _set_api_key, _valid_conf
    names = sorted(_CLIENTS_MAP)
    parser = ArgumentParser(prog="malsearch add-key", description="Set the API key of a client in the configuration "
                                                                  "file. The key is asked without being displayed.")
    parser.add_argument("client", nargs="?", type=str.lower, choices=names, metavar="CLIENT",
                        help=f"client name, asked if not given ({', '.join(names)})")
    parser.add_argument("-c", "--config", default="~/.malsearch.conf",
                        help="INI configuration file, created if it does not exist (default: ~/.malsearch.conf)")
    _autocomplete(parser)
    args = parser.parse_args(args)
    path = expanduser(args.config)
    try:
        if exists(path):
            config = _valid_conf(path)
        else:
            config = ConfigParser()
            config.path = path
        if (name := args.client or _ask_client(names)) not in names:
            parser.error(f"unknown client '{name}' (choose among: {', '.join(names)})")
        if config.get("API keys", name, raw=True, fallback="") and \
           input(f"{name} already has an API key. Replace it? [y/N] ").strip().lower() not in ["y", "yes"]:
            parser.exit(1, "nothing changed\n")
        key = ""
        if getattr(_CLIENTS_MAP[name], "_requires_key", True):
            if (key := getpass(f"API key for {name} (not displayed): ").strip()) == "":
                parser.error("empty API key")
        _set_api_key(config, name, key)
    except (EOFError, KeyboardInterrupt):
        parser.exit(1, "\nnothing changed\n")
    except (OSError, ValueError) as e:
        parser.error(str(e))
    print(f"{name} {['enabled (no API key needed)', 'API key saved'][len(key) > 0]} in {path}")


def _ask_client(names):
    """ Ask for a client name, with completion on <Tab> where readline is available (e.g. not on Windows). """
    print(f"Clients: {', '.join(names)}")
    try:
        import readline
    except ImportError:
        pass
    else:
        readline.set_completer(lambda text, i: ([n for n in names if n.startswith(text.lower())] + [None])[i])
        # macOS' Python may use libedit instead of GNU readline
        readline.parse_and_bind(["tab: complete", "bind ^I rl_complete"]["libedit" in (readline.__doc__ or "")])
    return input("Client: ").strip().lower()


def _autocomplete(parser):
    """ Complete the command line, when called by the shell for this purpose (see argcomplete). """
    from argcomplete import autocomplete
    autocomplete(parser)


def _is_add_key():
    """ Whether the command line, either being run or being completed by the shell, is the add-key command. """
    import os
    import sys
    if "_ARGCOMPLETE" not in os.environ:
        return sys.argv[1:2] == ["add-key"]
    # _ARGCOMPLETE is the number of words up to the program's name (e.g. 3 for "python -m malsearch")
    n = int(os.environ['_ARGCOMPLETE'])
    line = os.environ['COMP_LINE'][:int(os.environ['COMP_POINT'])]
    # the last word is the one being completed, hence not the command yet
    if (line + "|").split()[:-1][n:n+1] != ["add-key"]:
        return False
    # make argcomplete take the command as the program's name
    os.environ['_ARGCOMPLETE'] = str(n + 1)
    return True


def _parser(name, description, examples):
    from argparse import ArgumentParser, RawTextHelpFormatter
    descr = f"{name} {__version__}\n\nAuthor   : {__author__} ({__email__})\nCopyright: {__copyright__}\nLicense  :" \
            f" {__license__}\nSource   : {__source__}\n\n{description}.\n\n"
    examples = [f"malsearch {e}" if not e.startswith("malsearch ") else e for e in examples]
    return ArgumentParser(description=descr, formatter_class=RawTextHelpFormatter, add_help=False,
                          epilog="usage examples:\n  " + "\n  ".join(examples) if len(examples) > 0 else None)


def _setup(parser):
    args = parser.parse_args()
    if hasattr(args, "verbose"):
        import logging
        logging.basicConfig(level=[logging.INFO, logging.DEBUG][args.verbose])
        # silence third-party debug noise (urllib3 also logs request URLs, hence possibly API keys)
        for name in ["charset_normalizer", "requests_cache", "urllib3"]:
            logging.getLogger(name).setLevel(logging.WARNING)
    if not args.disable_cache:
        from requests_cache import install_cache
        install_cache("malsearch",
            use_cache_dir=True,                        # Save files in the default user cache dir
            cache_control=True,                        # Use Cache-Control response headers for expiration, if available
            expire_after=86400,                        # Otherwise expire responses after one day
            allowable_codes=[404],                     # Cache 400 responses as a solemn reminder of your failures
            allowable_methods=['GET', 'POST'],         # Cache whatever HTTP methods you want
            ignored_parameters=['api_key', 'apikey'],  # Don't match these request params, redact them from the cache
            match_headers=['Accept-Language'],         # Cache a different response per language
            stale_if_error=True,                       # In case of request errors, use stale cache data if possible
        )
    return args


def main():
    if _is_add_key():
        import sys
        return _add_key(sys.argv[2:])
    from os import makedirs
    from .__init__ import _CLIENTS_MAP, _valid_conf, _valid_hash, _valid_hash_file, _valid_number, \
                           download_samples, get_samples_feed
    from .clients.__common__ import _FORMATS, _MAX_LOOKUPS, _valid_lookups
    parser = _parser("MalSearch", "This tool is aimed to search for malware samples across some public databases",
                     ["2037f9b7dd268eef7d2e950b27c6cf80e3ba692d262c785ab67b04dc71c99bf9",
                      "094fd325049b8a9cf6d3e5ef2a6d4cc6a567d7d49c35f8bb8dd9e3c6acf3d78d --select malwarebazaar",
                      "-f hashes.txt -o samples --disable-cache",
                      "-m --format pe elf --select malwarebazaar urlhaus",
                      "-m -n 10 -o samples",
                      "add-key virustotal"])
    parser.add_argument("sample_hash", type=_valid_hash, nargs="*",
                        help="input hash (or 'add-key [CLIENT]' to set an API key, see 'malsearch add-key --help')"
                        ).completer = lambda **kwargs: ["add-key"]
    parser.add_argument("-f", "--from-file", type=_valid_hash_file,
                        help="get hashes from the target file (newline-separated list)")
    parser.add_argument("-m", "--from-malware-feed", action="store_true",
                        help="get hashes from malware feeds (default: False)")
    parser.add_argument("--format", dest="formats", nargs="+", type=str.lower, choices=list(_FORMATS),
                        metavar="FORMAT", help="only keep the feed entries of the given file formats ({})"
                                               .format(", ".join(_FORMATS)))
    parser.add_argument("--max-lookups", type=_valid_lookups, metavar="N",
                        help="with --format, look up the file format of at most N entries per feed that does not give "
                             f"it (default: {_MAX_LOOKUPS})")
    parser.add_argument("-n", "--number", dest="n", type=_valid_number, metavar="N",
                        help="only take the first N distinct hashes from the malware feeds (default: all)")
    opt = parser.add_argument_group("optional arguments")
    opt.add_argument("-c", "--config", default="~/.malsearch.conf", type=_valid_conf,
                     help="INI configuration file (default: ~/.malsearch.conf)")
    opt.add_argument("-o", "--output-dir", default=".", help="output directory for downloaded samples (default: .)")
    opt_clients = opt.add_mutually_exclusive_group()
    select = opt_clients.add_argument("--select", nargs="*",
                                      help="select the specified clients while downloading samples (default: all)")
    skip = opt_clients.add_argument("--skip", nargs="*",
                                    help="skip the specified clients while downloading samples (default: none)")
    select.completer = skip.completer = lambda **kwargs: sorted(_CLIENTS_MAP)
    opt.add_argument("-u", "--unpacked", action="store_true",
                     help="if available and target sample is packed, download unpacked version too")
    opt.add_argument("--disable-cache", action="store_true", help="disable requests cache")
    opt.add_argument("--no-check-hash", dest="check_hash", action="store_false",
                     help="do not check that downloaded samples match their hashes (default: check)")
    extra = parser.add_argument_group("extra arguments")
    extra.add_argument("-h", "--help", action="help", help="show this help message and exit")
    extra.add_argument("-v", "--verbose", action="store_true", help="display debug information (default: False)")
    _autocomplete(parser)
    args = _setup(parser)
    if args.from_file is not None:
        args.sample_hash.extend(args.from_file)
    if not args.from_malware_feed:
        import logging
        for opt, value in [("--format", args.formats), ("--max-lookups", args.max_lookups), ("-n/--number", args.n)]:
            if value is not None:
                logging.getLogger("malsearch").warning(f"{opt} only applies to malware feeds (-m)")
    if args.from_malware_feed:
        for h in get_samples_feed(**vars(args)) or []:
            args.sample_hash.append(_valid_hash(h.strip()))
    makedirs(args.output_dir, exist_ok=True)
    if len(args.sample_hash) > 0:
        download_samples(*args.sample_hash, **vars(args))
    else:
        import logging
        logging.getLogger("malsearch").warning("nothing to download")


if __name__ == "__main__":
    main()

