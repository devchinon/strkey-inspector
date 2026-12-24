# strkey-inspector

What's inside a Stellar address? This tool decodes one step by step, with no dependencies.

```text
$ cargo run -q -- GA7QYNF7SOWQ3GLR2BGMZEHXAVIRZA4KVWLTJJFC7MGXUA74P7UJVSGZ
type      account
key       3f0c34bf93ad0d9971d04ccc90f705511c838aad9734a4a2fb0d7a03fc7fe89a
checksum  0xd9c8 ok
```

## How an address is built

```text
[ version: 1 byte ][ key: 32 bytes ][ checksum: 2 bytes ]
                   then base32, 5 bits per character
```

- The **version byte** sets the first letter: `G` for accounts, `C` for contracts, `M` for muxed accounts, `S` for secrets.
- The **checksum** catches typos. One test changes every character of an address to every other letter and checks that all of them are refused.
- A **muxed** address carries an extra number, so one account can tell its customers apart.

If you paste a secret seed, the tool says so and doesn't print the key.

## Limits

- It knows `G`, `M`, `C`, `S`, `T` and `X` addresses. Newer types, such as signed payloads (`P`), are reported as unknown.
- A valid address isn't always an existing account. This tool never checks the network.

## Tests

```sh
cargo test
```
