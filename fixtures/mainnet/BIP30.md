# Historical BIP30 repeat blocks

These compact raw blocks cover the two mainnet exceptions grandfathered by
BIP30. The tests verify each serialized header hash, coinbase txid, UTXO
replacement, and the outpoints requested for Utreexo membership proofs.

| Height | Block hash | Raw fixture SHA-256 |
| ---: | --- | --- |
| 91842 | `00000000000a4d0a398161ffc163c503763b1f4360639393e0e4c8e300e0caec` | `95434eb656dd8feb2611648dc54f4d85d5fad64eaa6a892c89b09888c60fcd93` |
| 91880 | `00000000000743f190a18c5577a3c2d2a1f610ae9601ac046a38084ccb7cd721` | `f93f123ca5a9fb01cef7cf5b9caec38619b3c9a6d13eaa8dc65c1753c253f4a2` |

The raw fixtures were retrieved through the public [Blockstream Esplora
API](https://blockstream.info/api/). Their expected hashes match the
grandfathered exceptions in [BIP30](https://github.com/bitcoin/bips/blob/master/bip-0030.mediawiki)
and Bitcoin Core's `IsBIP30Repeat` implementation.
