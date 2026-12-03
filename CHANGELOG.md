# Changelog

## 0.3.0 (2026-12-03)

- Divisible NEP-11 probes: the `ownerOf` co-owner iterator, `balanceOf(owner, tokenId)`, and a partial
  `transfer(from, to, 1, tokenId, data)` with exact balance deltas, the `Transfer` event and the co-owner list
  afterwards (`ownerof.coowners`, `balanceof.token`, `transfer.partial`, `transfer.partial.deltas`,
  `transfer.partial.owners`).
- NEP-24 `royaltyInfo` probes: HALT, the `[recipient, amount]` pair shape, 20-byte recipients and amounts within the
  sale price (`royalty.halt`, `royalty.shape`, `royalty.recipient`, `royalty.amount`).
- `tokens()`/`tokensOf()` consistency: `ownerOf` agrees for every id `tokensOf(owner)` yields, and each of them is in
  `tokens()` (`tokensof.ownerof`, `tokensof.subset`). On mainnet this finds 8 neo3-boa NFTs whose `tokensOf` yields
  storage pairs or empty ids.
- Fix: the NEP-17 holder lookup failed on neo-go 0.124 nodes (now every public mainnet seed) with "invalid start:
  illegal base64", because 0.2.1 sent an integer `findstorage` start. The first page now sends no start and later
  pages send back the node's `next` unchanged. Live runs of tokens such as FlamingoSwapPair (id 30) get their
  transfer probes back.
