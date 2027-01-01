# Keg URL Guard

Telegraph miner for `URL_SAFE_GENERAL`. Deterministic, no language model.

## Use it

    curl "https://keg-telegraph.vercel.app/api/url-safe?url=paystack-verify.com"

Returns `url`, `verdict` (Safe, Suspicious, Malicious, Unknown), `detections` (number of sources flagging it), `summary`, `sources_checked`, `flagged_by`, `checked_at`.

Descriptor: https://keg-telegraph.vercel.app/keg-url-safe.yaml

## How a verdict is reached

The miner also follows redirects, reads the page's HTML without running scripts, reads its own script files for places data is sent (Telegram bots, Discord webhooks, outside forms), and looks up the domain's registration age. A page asking for a wallet recovery phrase, a branded password form on an unofficial address, or a domain under 30 days old is **Suspicious**. The `checks` field reports each step.

1. Listed by OpenPhish, CERT Polska or Cloudflare security DNS: **Malicious**.
2. Not listed, but imitates a Nigerian payment or crypto brand in its list: **Suspicious**.
3. Not listed, on free hosting such as vercel.app, with a money-related name: **Suspicious**.
4. Any other unlisted site on free hosting: **Unknown**, because anyone can publish there.
5. On an official brand domain, or resolves and is not listed: **Safe**.
6. Does not resolve, or DNS could not be checked: **Unknown**.

Errors: 400 for a missing or malformed URL, 503 if no phishing feed can be read.

## Limits

`Safe` means no checked source flags it, not that it is guaranteed harmless. New threats may not be listed yet. Page scripts never run, so content drawn by scripts is not seen. The brand list is small. Source data belongs to its publishers and is used under their terms.

## Serving

Hosted on Vercel's free tier using free public sources. Floor price 0.01 USDC. MIT licence.
