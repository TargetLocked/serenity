### Structure

```json
{
  "name": "",
  "url": "",
  "user_agent": "",
  "process": [
    {
      "filter": [],
      "exclude": [],
      "filter_type": [],
      "exclude_type": [],
      "invert": false,
      "remove": false,
      "rename": {},
      "remove_emoji": false,
      "rewrite_multiplex": {},
      "rewrite_domain_resolver": {},
      "pin_spki": false
    }
  ],
  "deduplication": false,
  "update_interval": "5m",
  "generate_selector": false,
  "generate_urltest": false,
  "urltest_suffix": "",
  "custom_selector": {},
  "custom_urltest": {}
}
```

### Fields

#### name

==Required==

Name of the subscription, will be used in group tags.

#### url

==Required==

Subscription URL.

#### user_agent

User-Agent in HTTP request.

`serenity/$version (sing-box $sing-box-version; Clash compatible)` is used by default.

#### process

!!! note ""

    You can ignore the JSON Array [] tag when the content is only one item

Process rules.

#### process.filter

Regexp filter rules, match outbound tag name.

#### process.exclude

Regexp exclude rules, match outbound tag name.

#### process.filter_type

Filter rules, match outbound type.

#### process.exclude_type

Exclude rules, match outbound type.

#### process.invert

Invert filter results.

#### process.remove

Remove outbounds that match the rules.

#### process.rename

Regexp rename rules, matching outbounds will be renamed.

#### process.remove_emoji

Remove emojis in outbound tags.

#### process.rewrite_multiplex

Rewrite [Multiplex](https://sing-box.sagernet.org/configuration/shared/multiplex) options.

#### process.rewrite_domain_resolver

Rewrite [`domain_resolver`](https://sing-box.sagernet.org/configuration/shared/dial/#domain_resolver) options.

The whole object is replaced, not merged. Applies to every outbound with dial fields.

#### process.pin_spki

Probe the TLS certificate of matching outbounds and pin its public key in
[`tls.certificate_public_key_sha256`](https://sing-box.sagernet.org/configuration/shared/tls/#certificate_public_key_sha256).
The client then accepts only that public key instead of verifying the certificate chain.

The probe trusts whatever certificate the server presents, the same as
`openssl s_client -connect <server>:<port> -servername <server_name>`, so a server probed through a hijacked network gets the attacker's key pinned.

Outbounds are skipped if they have no TLS server to probe, or already set `certificate`, `certificate_path` or
`certificate_public_key_sha256`. Reality, ECH, port hopping without `server_port`, Hysteria obfuscation and the V2Ray QUIC transport are skipped too.

Probes use the proxy that `HTTPS_PROXY` and `NO_PROXY` give for the server, as subscription downloads do.
TLS probes go through an `http`, `https` or `socks5` proxy. QUIC probes go through a `socks5` proxy, which must
support UDP ASSOCIATE, and connect directly otherwise.

Probes run on subscription updates, and an update waits up to 10 seconds for them.
Hashes are cached in the cache file and probed again on a random one of the next 3 updates.
Servers still being probed keep their previous hash, which is used for up to 8 updates after it expires.
Unreachable servers are left unpinned and retried after 1, 2, 4 and up to 8 updates.

`certificate_public_key_sha256` is removed for clients older than sing-box 1.13.0.

#### deduplication

Remove outbounds with duplicate server destinations (Domain will be resolved to compare).

#### update_interval

Subscription update interval.

`1h` is used by default.

A subscription whose `url` or `user_agent` changed is updated at startup, whatever the interval.

To update all subscriptions now, send `SIGUSR1` to the running server
(`systemctl kill -s USR1 --kill-whom=main serenity` for the systemd service). Not available on Windows.

#### generate_selector

Generate a global `Selector` outbound for the subscription.

If both `generate_selector` and `generate_urltest` are disabled, subscription outbounds will NOT be added to global groups.

#### generate_urltest

Generate a global `URLTest` outbound for the subscription.

If both `generate_selector` and `generate_urltest` are disabled, subscription outbounds will NOT be added to global groups.

#### urltest_suffix

Tag suffix of generated `URLTest` outbound.

` - URLTest` is used by default.

#### custom_selector

Custom [Selector](https://sing-box.sagernet.org/configuration/outbound/selector/) template.

#### custom_urltest

Custom [URLTest](https://sing-box.sagernet.org/configuration/outbound/urltest/) template.
