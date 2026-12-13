# Danu CLI

The danu CLI allows to run a danu node on any libc-compatible
system supported by rust.
Once started, it will connect to the danu network signalling server,
and then contact as many nodes as necessary to have a well-connected
network.
The most important options are:

```
danu [OPTIONS] [COMMAND]

Commands:
  realm   Handles Realms: list, create
  page    Adds, removes, and edits pages: list, create, modify, print
  crypto  Lists cryptographic keys stored (not implemented yet)
  stats   Prints the statistics of the different modules and then quits

Options:
  -c, --config <CONFIG>          Path to the configuration directory [default: ./danu-config]
  -n, --name <NAME>              Set the name of the node - reverts to a random value if not given
  -s, --signal-url <SIGNAL_URL>  Signalling server URL [default: wss://signal.danu.li]
      --stun-url <STUN_URL>      Stun server [default: stun:stun.l.google.com:19302]
      --turn-url <TURN_URL>      Turn server: username:password@turn:domain:port, with more URLs
                                 of the same server separated by commas, each `turn:` or `turns:`
                                 with an optional `?transport=udp|tcp`
                                 [default: something:something@turn:danu.li:3478,turn:danu.li:3478?transport=tcp]
      --disable-turn-stun        Disables all stun and turn servers for local tests
  -v, --verbose...               Increase logging verbosity
  -q, --quiet...                 Decrease logging verbosity
  -h, --help                     Print help
```

A configuration directory `./flnode` from fledger is moved to `./danu-config` on start, and its
`fledger_*` files are renamed to `danu_*`.

Run `danu --help` for all options, and `danu <command> --help` for the commands.
See [DHT_STORAGE.md](../../DHT_STORAGE.md) for how to store webpages.

When `danu` is called for the first time, it creates the configuration
directory and puts the configuration in it.
One of the configuration files contains the private key of the node,
which signs the pages you create, so keep it secure and don't share it.
