# DHT Storage for webpages

Using the DHT storage module from fledger, you can store data in a decentralized way.
A first use-case is to store and retrieve webpages from fledger:

1. You create a static version of your website (with [Hugo](https://gohugo.io/), [Jekyll](https://jekyllrb.com/) or others)
2. You upload it to the fledger network
3. Your webpage is served from your node while it's online, or from other people's nodes when you're offline

How the Flos are stored, synchronized and replicated is described in the
[dht_storage module](./danu-modules/src/dht_storage/README.md).

In a future version, fledger will also track how long you're online and how many other pages
you're serving.
This will allow a tit-for-tat sharing: the longer and the more other pages you store and serve,
the longer other nodes will store and serve your pages.

## Pages and realms

All pages live in a realm (`FloRealm`), which defines the size limits of the storage.
A realm has a root page, and every page is a `FloBlobPage` with a path and an
`index.html`. A page can point to a parent page, which gives the hierarchy of paths.

## In the browser

Go to [Fledger Web](https://web.fledg.re) to connect as a node.
The home page of the realm is shown, with its parent and children pages.
In the _Store webpage_ module you can:

- create a page: enter its path and content, then _Create Page_. If the path starts with
  the path of an existing page your key can modify, the new page is attached to it;
- edit one of your pages: change its path or content, then _Update Page_.

## On the command line

The [fledger CLI](./cli/fledger/README.md) has the same functions:

```bash
fledger realm list
fledger realm create <name> [max_space] [max_flo_size]
fledger page list
fledger page create <realm> <path> <content>
fledger page modify <realm> <path> content <content>
fledger page modify <realm> <path> path <new_path>
fledger page print <realm> <path> [file]
```

## Private key storage

A page is protected by a write condition on the `Verifier` of the node's `Signer`.
The browser keeps this signer in its `localStorage`, and the CLI in its configuration
directory (`./danu-node` by default).
If you lose it, you can't modify your pages anymore.

## Technical details

Fledger does the following when you create a webpage:

1. Uses the node's `Signer`, created on the first start
1. Creates a `FloBlobPage` whose write condition is the `Verifier` of that `Signer`
1. Attaches the page as a `Cuckoo` to the root page of the realm, so other nodes find it

### Open questions

- is there a need for a hierarchical storage of the FloBlobs?
- how to discover a page given its name?
  - the ID could depend on the hash of the name
  - a separate DNS system to resolve names to IDs
- how to discover the pages stored?
  - create a list of all domains if they point to a home-page
  - the home-pages link to the other pages
- should there be a main-domain with given subdomains (social, blog, tests) that can
  be populated by new users?
