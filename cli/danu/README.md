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
  -c, --config <CONFIG>          Path to the configuration directory [default: ./danu-node]
  -n, --name <NAME>              Set the name of the node - reverts to a random value if not given
  -s, --signal-url <SIGNAL_URL>  Signalling server URL [default: wss://signal.fledg.re]
      --disable-turn-stun        Disables all stun and turn servers for local tests
  -h, --help                     Print help
```

Run `danu --help` for all options, and `danu <command> --help` for the commands.
See [DHT_STORAGE.md](../../DHT_STORAGE.md) for how to store webpages.

When `danu` is called for the first time, it creates the configuration
directory and puts the configuration in it.
One of the configuration files contains the private key of the node,
which signs the pages you create, so keep it secure and don't share it.
