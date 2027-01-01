# From a stored name to an exported file

One small history to follow by hand, with `FORMAT.md` for the rules, `walkthrough.bin` for the bytes and tools for hexadecimal, BLAKE3 and XChaCha20-Poly1305. Without an X-Wing tool, take the shared secret as given. Device a writes the file `report` and moves it to `moved` while device b edits `report`. The devices finalize a first cut, retire the first version and, 31 days later, finalize a second cut that compacts it. Then the store is exported.

Every value here is synthetic. The clock starts at 1767225600000 (Unix epoch milliseconds), the random bytes come from a fixed sequence, and the keys protect nothing. Both devices use the password `walkthrough test password`; it guards their local databases only, and no store object depends on it.

Numbers are decimal and bytes are lowercase hexadecimal. A comma between inputs of a hash means that their bytes follow each other. `recover.py check-vectors format-vectors` recomputes each table and names the heading and the row that does not hold.

## Physical objects

`walkthrough.bin` is these objects one after another, in this order. After its last `b3-` a name gives the BLAKE3 of the object in the base32 of section 2.2 and its length in 8 hexadecimal digits, so each name but the descriptor, the empty store marker and the two open tails can be checked against its bytes (sections 4 and 6.2). Two parts of the store are left out for size: the first checkpoint, which the second one replaces, and one page that the bytes here rebuild (see Compaction).

| Object | Start and length | Content |
| --- | --- | --- |
| `c/nmsqm3yt0s5f6yt3eww61scqzfj2nspzzn8stj051ye2j7f6t2yg/0000000000000/0000000000000001-b3-27j50wk7ge2cstb336hqcbxxhrr6xwhgvzz4d8yntm1fc3djmdag-0000033b` | `0 827` | checkpoint manifest |
| `cipherfs-store.json` | `827 162` | store descriptor, with the VaultId |
| `i/nmsqm3yt0s5f6yt3eww61scqzfj2nspzzn8stj051ye2j7f6t2yg/0000000000000/.open-0000000000000001` | `989 5520` | open tail of device b |
| `i/q859wvdkrtd3rgb940qj58mjgpcypef3m43fxw4rqgtx9d083f50/0000000000000/.open-0000000000000001` | `6509 16695` | open tail of device a |
| `k/0/b3-0wmx7s3ve1513279vv5xcf0k8c77dyc1gcp0kydv85bbwt94f0vg-00000075` | `23204 117` | page, kind 34 |
| `k/1/b3-15y3ffbdbae4s1vaf0rcnxdj5292h443ks7rdrdw975dj5fesebg-000001f0` | `23321 496` | page, kind 1 |
| `k/3/b3-3ryj9371spgnf1f7yefmgq7wb7gg651cs1ygzx1zdqqf9na78kc0-0000028c` | `23817 652` | page, kind 1 |
| `k/5/b3-55669dvg3yxq8nnct06b2c6yf4cmd69yn1f6523hn9wmy8vkrj1g-00000357` | `24469 855` | page, kind 1 |
| `k/6/b3-698p6hdpem6qfggqrvk2091bt3md3meyrxwh0cx97q43nkph63r0-0000037b` | `25324 891` | page, kind 49 |
| `k/c/b3-crf8pd0g7vfgx4pa6dwhx1yansk4shsr7d65f0dmkfydzqx8w3g0-00000075` | `26215 117` | page, kind 35 |
| `k/f/b3-fhb1g9jry15kgd9tjm9rkabxxz1p5pdc0m89rv7gvaz9j7cs5sk0-00000075` | `26332 117` | page, kind 35 |
| `k/g/b3-gtsm5ya6ae588vf5bajmpgxnyr8jjpvqa17dex5wdc1ms0wc3qfg-000016ed` | `26449 5869` | page, kind 1 |
| `k/n/b3-n2bj2wtptpm7h1txa3snavwjs3sjn4pjwqcf43gvajn24acte280-00000341` | `32318 833` | page, kind 2 |
| `k/p/b3-pdqnk9h8sjnas4m5n5phkdf6jjhq31aay14x6qbn5q2n88hydh60-00000104` | `33151 260` | page, kind 1 |
| `k/q/b3-qpdwj0vrp55bdzsn9vmqhe7ytkvm8brabpvftrjedf265thxv29g-00000075` | `33411 117` | page, kind 34 |
| `k/w/b3-wf3yp61125cv6zt4qm6gtk8rx52a3mj8x7h9c5nsffznx21542tg-000000ad` | `33528 173` | page, kind 33 |
| `k/z/b3-zkjw3m4ddcvw3p1qvv9dm8vr06e1am0ne87yycbgtq61m3cqcv1g-00000075` | `33701 117` | page, kind 36 |
| `p/nmsqm3yt0s5f6yt3eww61scqzfj2nspzzn8stj051ye2j7f6t2yg/0000000000000/0000000000000001-b3-8t7pjhdytysrm6w8b93jjmdkxwmzqw7kmcv0n22gn0wqbw0pd5b0-00000036` | `33818 54` | pack: nonce, ciphertext and tag of one unit |
| `p/q859wvdkrtd3rgb940qj58mjgpcypef3m43fxw4rqgtx9d083f50/0000000000000/0000000000000001-b3-3xxtmas928dxe36wn9xz4m2hds6njzedg1ps6vhs10dx0w7rrt90-00000038` | `33872 56` | pack: nonce, ciphertext and tag of one unit |
| `r/6/b3-6xa43jaf8nsx5ge89d3z3hsvskxdczt9tvfzaqw368n8340ezthg-00000b0b` | `33928 2827` | recovery object of device a |
| `s/fzcs4dbxv2be5peqbtx79r0r9g` | `36755 0` | store marker, named by the StoreId |

## Recovery key and epoch keys

The recovery key is the only secret a reader starts with. It opens the box in the `r/` object, and the box holds both epoch keys (sections 2.3, 5.1, 5.2 and 6.3).

| Name | Value | Computed from |
| --- | --- | --- |
| recovery key | `D7F5X-XVTRE-4P1RP-8JGZG-VQE2S-AC74A-17M6T-QHMDH-5KB86-B9QBB-5JQ5G` | given; a test credential |
| recovery secret | `69de5ef77ac38960e2c8943f0dddc2ca98722827a1b578d1b12cd6832d375acb` | first 32 bytes of the decoded text |
| X-Wing seed | `54885f497343ade99ce45aa925dca1136a33b22fc9612d378a14a117ec2463df` | derive_key("cipherfs recovery x-wing seed v1", recovery secret) |
| shared secret | `28cf5248491e617c8a3224363b54647d323485a770288a6795e65beedd3d688f` | X-Wing decapsulation of the KEM ciphertext in field 4 |
| box key | `036f6ed1ef744be95c0003e9d881c2a9208c3279143cae265dfc3689c8f498b9` | derive_key("cipherfs x-wing sealed box v1", shared secret, u32be(2), KEM ciphertext, public key) |
| K_0 | `4ab487d880fc43c22886a0c4b3db5f63fa1457a430d8ec6a8bdf6cc01324c0da` | the key of the genesis epoch in the opened `EpochKeyBundle`; also the master key |
| K_1 | `1733f77b4cc6cba407d85bf42b61a6d61e4d8507edea33e7c97b7db553961667` | the other key of the bundle |
| epoch 0 | `08c61180b22ceb79ccfc46cfc5ffcb8305193a8bb3a4871794f88fd411e32965` | derive_key("cipherfs epoch identity v1", K_0) |
| epoch 1 | `7532d63bcb88ce59cc79cdfb64b9bc9785ff7a97795de36097e31ea6daa15354` | derive_key("cipherfs epoch identity v1", K_1) |

## Derived keys

The index keys open segments, manifests and pages. The other keys come from K_0 and never change (sections 5.3 to 5.5).

| Name | Value | Computed from |
| --- | --- | --- |
| index key 0 | `f1b68e2ddff98d02ac802e3e57477ee9f80978ef2d91f5b34421a689169f2c38` | derive_key("cipherfs index v1", K_0) |
| index key 1 | `773ed4422218b7c73c14897670766b6b6884f8eb7cc8cfb721281d28b2b00176` | derive_key("cipherfs index v1", K_1) |
| object identity key | `c11642b492aca4ec2c1943b6f0b840d21b87aa6ac86d480a42d1031ebe97b810` | derive_key("cipherfs object identity v1", K_0) |
| unit identity root | `8e972f7bd8ffcf225ca54c91312cdadf0d0e280ed57b496c8fe62f140858f2ec` | derive_key("cipherfs unit identity v1", K_0) |
| unit identity key | `1489bc3eb9807642d271de54a1751555dc5c7fe5aeefed7e4eac51473c35910b` | derive_key("cipherfs unit subtree v1", unit identity root, 16 zero bytes of the root subtree) |

## Segments

After its 12-byte header a tail holds `u32be(length)` and one signed segment, repeated. Bytes 84 to 115 of a segment name its epoch. The value gives the start in the tail, the length, the epoch, the record kinds and the first 8 bytes of the segment's identity, which is its BLAKE3. The last rows open `a4` completely; bytes 0 to 119 are its associated data (sections 6.1 and 6.2).

| Segment | Start, length, epoch, kinds, identity | Meaning |
| --- | --- | --- |
| a1 | `16 2883 0 16,17 6fa72f5cc2a283fd` | genesis, member |
| a2 | `2903 4402 0 32 c3ed4120c3945c58` | epoch keys |
| a3 | `7309 3086 1 17 fc32c5209f3da16f` | member |
| a4 | `10399 487 1 1 751efa3ea1c9230d` | version |
| a5 | `10890 525 1 1 7917ac25a69fe41b` | version |
| a6 | `11419 607 1 2 3f3cc68511b1df37` | pack locator |
| a7 | `12030 580 1 96 0eee217be4385524` | synchronization position |
| a8 | `12614 621 1 96 f0ba313086a93409` | synchronization position |
| a9 | `13239 561 1 80 03ce8cc5881ddce9` | retirement |
| a10 | `13804 1035 1 113 db79384bc891ad0d` | anchor candidate |
| a11 | `14843 631 1 114 d3ed9b1df0d37a8c` | anchor vote |
| a12 | `15478 582 1 96 0a9176126f82d55e` | synchronization position |
| a13 | `16064 631 1 114 1e57607206ddf1f5` | anchor vote |
| b1 | `16 564 1 1 e707a6837871deb8` | version |
| b2 | `584 607 1 2 117cc6ff378bc37e` | pack locator |
| b3 | `1195 623 1 96 667bf5182df12c3a` | synchronization position |
| b4 | `1822 631 1 114 54236c1f7a3df9b8` | anchor vote |
| b5 | `2457 464 1 96 73ca5fd828ee6111` | synchronization position |
| b6 | `2925 561 1 1 436aaac1525d1661` | version |
| b7 | `3490 543 1 96 365ac25b3709edb6` | synchronization position |
| b8 | `4037 928 1 113 ac745733338a63ed` | anchor candidate |
| b9 | `4969 551 1 114 84d1da2664d02747` | anchor vote |
| a4 nonce | `60a38d317c1861ca95baf73dfe8e16b5026518b804c61b18` | bytes 120 to 143 |
| a4 plaintext | `0aa3010a2408011220fc32c5209f3da16f9c636bd19e4600877bc9ce8a2f46aa496a42b4a043e282c110e8d7eab6b7332224080112206fa72f5cc2a283fd45dd33a86f8936d2fbdf0cf89c539632e4e91258dbd55897324e0a4c0a20ba0a9e6db3c69a3c4169202f22a2928599eb39e3a106fef098bc35d4b4081bca10031803222408011220fc32c5209f3da16f9c636bd19e4600877bc9ce8a2f46aa496a42b4a043e282c1125f0a560a540801121020dc157bcfcd1c5b67d63b186daaea6222067265706f72748201350880a8a699c594b986318a01280a2408011220a3d53b3b31924ee73805051f41219e378b48847e03e2cce8bd837d1ba95c2ebe101010e8d7eab6b733` | XChaCha20-Poly1305 under index key 1 of bytes 144 to 64 before the end; a `SegmentPayload` |

## Versions

Device a wrote `report` (`a4`) and moved it (`a5`); device b, which had only seen `a4`, edited it (`b1`). Each body is the signed `VersionBody` of the record (sections 5.5 and 7.1).

| Name | Value | Computed from |
| --- | --- | --- |
| base body | `0801121020dc157bcfcd1c5b67d63b186daaea6222067265706f72748201350880a8a699c594b986318a01280a2408011220a3d53b3b31924ee73805051f41219e378b48847e03e2cce8bd837d1ba95c2ebe1010` | record of `a4` |
| base VersionId | `53936a1a2f1b246b93b233fda1fd5bf9a1b8a52c187d14497df90f542226d573` | derive_key("cipherfs version id v1", base body) |
| base path and time | `report 1767225601000` | the body, and the commit time of its record |
| move body | `0801121020dc157bcfcd1c5b67d63b186daaea621a240801122053936a1a2f1b246b93b233fda1fd5bf9a1b8a52c187d14497df90f542226d57322056d6f7665648201350880a8a699c594b986318a01280a2408011220a3d53b3b31924ee73805051f41219e378b48847e03e2cce8bd837d1ba95c2ebe1010` | record of `a5` |
| move VersionId | `49bf490c340ed12672a7d415fa106f328a1941df89081a86b68fbf89b6230487` | derive_key("cipherfs version id v1", move body) |
| move path and time | `moved 1767225602000` | the body, and the commit time of its record |
| edit body | `0801121020dc157bcfcd1c5b67d63b186daaea621a240801122053936a1a2f1b246b93b233fda1fd5bf9a1b8a52c187d14497df90f542226d57322067265706f72748201350880f8d28cd494b986318a01280a240801122073746ba7943cac9e6dca4f91094fced77b369bd9ef7640c99b1251f32c3d8ba7100e` | record of `b1` |
| edit VersionId | `8d39cc32898c1564b54cd7008ce51f811b6ee46743a0aaf2cf669d7b92f0819d` | derive_key("cipherfs version id v1", edit body) |
| edit path and time | `report 1767225603000` | the body, and the commit time of its record |
| object key | `20dc157bcfcd1c5b67d63b186daaea62` | the same in the three bodies |
| FileId | `bfa848dec816f442f7e34f98d4a7f34f` | first 16 bytes of keyed_hash(object identity key, "cipherfs file id v1", bytes 00 01 01, object key) |

## First finality cut

Candidate 1 is the record of `a10`. It fixes how far each device's log counts, and both writers sign it. Once their votes are in the store, the cut is final (section 7.6).

| Name | Value | Computed from |
| --- | --- | --- |
| candidate 1 identity | `b28004ebc284f50e8f5b03515847fd4065d40709976bf4f129f196139448514f` | derive_key("cipherfs anchor candidate v1", the candidate message) |
| previous anchor | `6fa72f5cc2a283fd45dd33a86f8936d2fbdf0cf89c539632e4e91258dbd55897` | candidate field 3; the identity of `a1`, the genesis segment |
| height and finalized time | `1 1767232804000` | candidate fields 4 and 9 |
| cut of device b | `3 667bf5182df12c3aa1dea20b4bedc4185ddc1a241188c2f1421cf3b7990ef811` | candidate field 6; the identity of `b3` |
| cut of device a | `9 03ce8cc5881ddce95924e2a027ad0c642ff6e3fa584e7f7aa2dfad130b3a41ca` | candidate field 6; the identity of `a9` |
| signer configuration | `469984778f92a01bb7f934532755e903dc3329d59d84ce58be3d78a8f71a9c1b` | derive_key("cipherfs anchor configuration v1", VaultId, u32be(2), both DeviceIds in ascending order); candidate field 8 |
| vote preimage | `636970686572667320616e63686f7220766f74652076310029652e02aa2693a695193309a329059e000000016fa72f5cc2a283fd45dd33a86f8936d2fbdf0cf89c539632e4e91258dbd5589700000001b28004ebc284f50e8f5b03515847fd4065d40709976bf4f129f196139448514f01` | "cipherfs anchor vote v1", 00, VaultId, u32be(1), previous anchor, u32be(1), candidate 1 identity, vote field 4 |
| vote of device a | `4f5d82f53b914601ef14ed82c8cd910f0a5f73ab64047e98bee04ced12273cefc3bf2c472190ae76e00740e6763dc1aa5fd3250633843a7723bb46cf596f950a` | record of `a11`; Ed25519 over the preimage by its author |
| vote of device b | `2ca6c1974767229ff3817da8c60f02676e43288eb6f2cbf43ddffffd0f469ad2eb56991eff790ae7d7b30ca02f661bcaf26c845e906a9be255e87e847adc1201` | record of `b4`; Ed25519 over the preimage by its author |

## Head bitmap

A checkpoint sorts the version records of its cut by DeviceId, sequence and ordinal; both cuts here hold the same three. Bit 0, the highest bit of the first byte, belongs to the first of them. `a0` is `1010 0000`: the edit and the move are heads, and the base has successors. Nothing is retired, and neither pack is released (section 6.4).

| Name | Value | Computed from |
| --- | --- | --- |
| bit 0 | `b1 8d39cc32898c1564b54cd7008ce51f811b6ee46743a0aaf2cf669d7b92f0819d` | the edit |
| bit 1 | `a4 53936a1a2f1b246b93b233fda1fd5bf9a1b8a52c187d14497df90f542226d573` | the base |
| bit 2 | `a5 49bf490c340ed12672a7d415fa106f328a1941df89081a86b68fbf89b6230487` | the move |
| head bitmap page | `23204` | candidate field 11; the start of the object it names |
| head bitmap | `a0` | the page under index key 1 |
| retired bitmap | `00` | the page of candidate field 12 |
| released bitmap | `00` | the page of candidate field 13 |

## Merged presentation

Neither head saw the other: `b1` lists device a only up to `a4`, and `a5` lists nothing of device b. The file therefore has two heads, and a reader of anchor 1 shows them merged (section 7.1).

| Name | Value | Computed from |
| --- | --- | --- |
| selected head | `edit` | neither head precedes the other, so the later commit time wins |
| merge base | `base` | the only version both heads descend from |
| shown content | `edit` | the only head whose content differs from the base |
| shown path | `moved` | the move is the only head whose path differs from the base |

## Compaction

Device a asked to retire the base in `a9`. Anchor 1 is the first whose cut holds that record, so its finalized time starts the grace: 30 days, as this vault has no `RetentionPolicy` record. An unresolved multi-head conflict protects its common ancestors from retirement, so device b resolves the conflict in `b6` at `moved`. Anchor 2, the record of `b8`, is the first after the deadline and retires the base (sections 6.4, 7.1 and 7.5).

| Name | Value | Computed from |
| --- | --- | --- |
| retirement body | `0a20ba0a9e6db3c69a3c4169202f22a2928599eb39e3a106fef098bc35d4b4081bca10a0efeab6b7331a240801122053936a1a2f1b246b93b233fda1fd5bf9a1b8a52c187d14497df90f542226d5732001` | record of `a9`; field 3 is the base VersionId |
| deadline | `1769824804000` | finalized time of anchor 1 plus 2592000000 |
| candidate 2 identity | `8468330551df2cf1f4307249e80d0395ee9def4d0ddf00bf8d66f0ccf65724a6` | derive_key("cipherfs anchor candidate v1", the candidate message) |
| candidate 2 height and finalized time | `2 1769911205000` | candidate fields 4 and 9; not before the deadline |
| checkpoint manifest | `0` | candidate field 5; the start of the object it names, a `CFSCMAN` container under index key 1 |
| authority archive page | `k/x/b3-xt1b52aydjyxvdf42wpc56e5sxfz7pmtvxzda8sa2kd4fg6jpe1g-00002903` | left out of `walkthrough.bin`; kind 48 under index key 1, its plaintext is `u32be(length)` and bytes of `a1`, `a2`, `a3`, its nonce the derived one of section 6.4 |
| retired bitmap | `20` | the base bit in anchor 2's version order |
| head bitmap | `40` | only the resolved version is a head |
| compacted data | `000000010000000153936a1a2f1b246b93b233fda1fd5bf9a1b8a52c187d14497df90f542226d573bfa848dec816f442f7e34f98d4a7f34f01` | page of kind 33: u32be(1), u32be(one entry), base VersionId, FileId, 01 for a file |
| shown content | `resolved` | the sole surviving head |
| shown path | `moved` | the sole surviving head |

## Exported plaintext

The edit has one unit. The locator in `b2` says which pack holds it, and where. Opening it gives the file that an export of this store writes (sections 5.4, 7.2 and 8).

| Name | Value | Computed from |
| --- | --- | --- |
| unit identity | `73746ba7943cac9e6dca4f91094fced77b369bd9ef7640c99b1251f32c3d8ba7` | `ContentBody` field 17 of the edit body |
| pack | `33818` | slot, hash and length in the locator; the start of the object they name |
| scheme, offset and length | `1 0 54` | the same locator |
| unit key | `dd58f31ca7e3bf72a3535e68184bdc0159079b9c3a309fd788bb9c9dd068f236` | derive_key("cipherfs unit key v1", derive_key("cipherfs epoch subtree v1", K_1, 16 zero bytes), u32be(scheme), u32be(1), unit identity) |
| unit associated data | `636970686572667320756e69742064617461207631000000000129652e02aa2693a695193309a329059e00000000000000000000000000000000000000017532d63bcb88ce59cc79cdfb64b9bc9785ff7a97795de36097e31ea6daa153540000000173746ba7943cac9e6dca4f91094fced77b369bd9ef7640c99b1251f32c3d8ba7` | "cipherfs unit data v1", 00, u32be(scheme), VaultId, 16 zero bytes, u32be(1), epoch 1, u32be(1), unit identity |
| unit nonce | `b49a2d0bdf5dd847423948acfcbcba8f8941b6b47cff43ec` | the first 24 bytes of the range |
| unit plaintext | `65646974656420636f6e74656e74` | the rest of the range, opened; keyed_hash(unit identity key, plaintext) is the unit identity |
| exported file | `moved` | the shown path |
| exported text | `edited content` | the exported bytes read as UTF-8 |
