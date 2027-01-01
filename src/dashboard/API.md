# Dashboard HTTP API

What `web/` sends and expects. Bodies are UTF-8 text with `\n` line ends unless said otherwise.

Every request but the page files and `/login` carries `Authorization: <token>` (the token alone). No or wrong token: 401.
An error answer is its status and one plain sentence for the user as the body.

| Request | Body | 200 answer |
|---|---|---|
| `GET /`, `/loader.js`, `/app.wasm`, `/style.css`, `/icon.svg` | | the file from `asset_at`, `Content-Encoding: gzip`, `Content-Security-Policy: ASSET_CSP` |
| `POST /login` | the password, nothing else | the token; 401 wrong, 429 too many tries |
| `GET /data?tables=<a,b>&log=<n>&client=<ip>` | | binary, `encode_data`; `tables` may be empty, `log` and `client` absent. `client` is the address whose top names the table `ctop` gives. Time spans: see below |
| `GET /cache?from=<n>` | | binary, `cache_start`, `cache_row`, `cache_done`. `hits` of a row are recent hits: answers served from this entry, halved each time the entry is refreshed. They decide the prefetch (`cache.prefetch`, 0 and so off by default) |
| `GET /config` | | config form |
| `POST /config` | `hash <hash>\n` then the whole TOML text | config form; 409, 400 |
| `POST /edit` | `hash <hash>\n` then edit lines | config form; 409, 400 |
| `POST /confirm` | `keep` or `undo` | config form |
| `POST /action` | `pause=<minutes>`, `resume`, `refresh-lists`, `flush-cache`, `flush-cache=<name>` or `clear-stats` | empty |

## Config form

```
confirm 60 http://192.168.99.1:8055/     only after a change that waits for /confirm; the URL may be empty
hash <any text without spaces>
path /etc/hemux/hemux.toml
set <section.key> <value>                 the rest of the line; may be empty
item <section.key> <value>                one line for each entry of a list
override <name> <address>[,<address>]
device <name>                             one for each [[device]], in file order; the lines up to the next `device` are its
from <address or network>
block <rule>
allow <rule>
blocking <true|false>                     always sent
filter_aaaa <true|false>                  only when the device sets it
toml
<the config file as it is, to the end of the body>
```

`set` keys: `server.bind_addr`, `server.data_dir`, `server.filter_aaaa`, `server.dns64`, `server.rate_limit`,
`upstream.mode`, `upstream.timeout_ms`, `upstream.hedge_ms`, `upstream.dnssec`, `cache.max_entries`, `cache.min_ttl`, `cache.prefetch`, `cache.serve_stale`,
`blocking.enabled`,
`blocking.refresh_hours`, `dashboard.enabled`, `dashboard.bind_addr`, `dashboard.password`, `dashboard.log_size`,
`dashboard.theme`, `dashboard.accent`, `dashboard.show_local`, `dashboard.menu_collapsed`. Booleans are `true` or `false`. Every key is sent, with its default when the file has none.
A file that does not load gives only `hash`, `path` and `toml`.

`item` keys: `upstream.address`, `upstream.fallback`, `lists.blocklists`, `lists.block`, `lists.allow`.

## Edit lines

One or more, applied together or not at all:

```
set <section.key> <value>       also dashboard.enabled false
list <section.key> <n>          the next n lines are the whole new list
override <name> <address>[,<address>]
unoverride <name>
device <n>                      the next n lines are one device in the words of the form: name (required), from, block,
                                allow, blocking, filter_aaaa. One with this name is replaced where it stands, a new one
                                is added at the end of the file. Comments inside a replaced device are lost
undevice <name>
```

A `[[device]]` change is live at once. At most 32 devices, 1 to 16 `from` entries each; a pattern in a device's `block` or `allow`
is refused, and so is an exception (`@@`) in its `block`. In its `allow`, `@@||name^` means the same as `name`, as in
`[lists] allow`.

## Time spans

A table of a time span is asked for as `<name>.<span>`, e.g. `tables=info,count.15m,count.1d,sum.all`; the same name may come
with several spans in one request. An unknown name or span is skipped. The second byte of a table header is the span number.

| Span | Number | Slots | For |
|---|---|---|---|
| `15m` | 1 | 90 x 10 s | `count`, `bands`, `rt`, `sum`, `names`, `map`, `who` |
| `1h` | 2 | 60 x 1 min | the same |
| `1d` | 3 | 96 x 15 min | the same |
| `1w` | 4 | 84 x 2 h | the same |
| `all` | 5 | since the start or the last `clear-stats` | `sum`, `names`, `map`, `who` |

`total` (no span in the request) holds the counters since the start as u64; queries per second are the difference between two polls. Slots are aligned to Unix time (slot number =
ms / step), oldest first, the last one still filling; a query is in every span at once, so the sum of a longer span is never
below that of a shorter one. `names`, `map` and `who` cover their span only roughly: they are kept in buckets
(5 x 3 min, 4 x 15 min, 8 x 3 h, 7 x 1 d), the newest still filling. p50 and p99 are within 9 % of the true value.
All names are kept once in a table of 1,024: when it is full, the least asked names of each bucket give way, the long buckets
first, so a table may show fewer names than it could. A clock that goes back loses nothing: the slots go on from the new time.
`day`, `times`, `flow` and `top` are gone. An answer is at most 64 KB and a table that does not fit is left out: a page should
ask for the tables of one view at a time (all of `map`, `bands`, `rt` and `lists` at their largest do not fit together).
The record layouts are at the top of `data.blood`.

## Clients

Bit 1 of `flags` in the `info` table says that a client that is not loopback was counted; only then the tables
`clients` (the 32 most active, with the index of the `[[device]]` each matches) and `ctop` have records. Each log
record ends with the 16 bytes of its client's address, IPv4 as `::ffff:a.b.c.d`. The layouts are at the top of
`data.blood`.

Values are plain text; the server quotes them. The page may send a list unchanged.

## Answers that are not 200

401 no or wrong token, 409 the file changed or a change waits for `/confirm`, 400 the config would not load or
could not be put to use (address in use, an upstream that does not answer its test query), 413 a request over 72 KB,
429 too many wrong passwords, 500 the config file cannot be read or written. An answer to `/edit` or `/config` can take
as long as `upstream.timeout_ms` when a new upstream is tested.
