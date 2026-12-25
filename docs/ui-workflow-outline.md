# Harbor phone UI workflow outline

An editable, scrollable UI map for Harbor. Use BlueWallet’s actual phone navigation as the layout reference, then place Harbor’s extra wallet, privacy, network, vault, and companion features inside those same screens. This is a discussion draft, not an implementation specification.

**Source reference:** BlueWallet `master` at commit `b4704d571ce6a3b2ee4e9d5194231417d80709f6`. The source shows a wallet-list home, wallet transaction screens with persistent Send / Receive actions, and a Settings screen with General, Currency, Language, Encrypt Storage, Network, Tools, and About. Harbor’s current tabs are a different structure; this outline proposes the BlueWallet phone structure.

**Labels:** **BlueWallet pattern** describes the mobile screen flow. **Harbor addition** places a feature Harbor needs in that flow. **Current Harbor** records behavior already present in the checked-in app.

## Visual treatment

Follow BlueWallet’s phone layout: wallet cards, a large balance header on the selected wallet, grouped settings rows, and fixed Send / Receive actions. Keep Harbor’s visual identity: AMOLED black, high-contrast text, and large recognizable fruit icons. Use card gradients as a wallet-type accent and keep the fruit icon and wallet label readable at phone size.

## Interactive scroll graph

Click a graph node to jump to its section. Expand or collapse each section using its disclosure arrow. Edit the outline directly.

```mermaid
flowchart TD
  Start["Launch / unlock"] --> Hub["Wallets home · wallet cards + activity"]
  Hub --> Add["+ Add wallet"]
  Hub --> Selected["Open wallet"]
  Hub --> Scan["Floating Scan action"]
  Hub --> Settings["Settings · top-right control"]

  Selected --> WalletHome["Wallet screen · balance + transactions"]
  WalletHome --> Receive["Floating Receive"]
  WalletHome --> Send["Floating Send"]
  WalletHome --> Manage["Wallet options · details / addresses / coins"]

  Add --> Create["Create · restore · import · hardware · multisig"]
  Send --> Compose["Recipient · amount · fee · coin control"]
  Compose --> Review["Review transaction"]
  Review --> Sign["Harbor signer or external PSBT flow"]
  Sign --> Final["Import · inspect · finalize"]
  Final --> Broadcast["Broadcast, save, or export"]

  Settings --> General["General"]
  Settings --> Currency["Currency"]
  Settings --> Security["Encrypt Storage / Security"]
  Settings --> Network["Network"]
  Settings --> Tools["Tools"]
  Network --> Profile["Chain profile"]
  Network --> Backend["Sync source"]
  Network --> Transport["Server / transport / privacy"]
  Network --> Companion["Companion / watchtower"]

  click Hub "#wallets-home" "Open BlueWallet-shaped wallet hub"
  click WalletHome "#wallet-screen" "Open the selected wallet screen"
  click Send "#send-flow" "Open Send and signing flow"
  click Receive "#receive-flow" "Open Receive flow"
  click Manage "#wallet-options" "Open per-wallet actions"
  click Network "#network-settings" "Open Harbor network additions"
  click Tools "#settings-tools" "Open mobile tools"
```

## 1. Launch and unlock

<details open>
<summary><strong>BlueWallet pattern: unlock, then land on the wallet hub</strong></summary>

```text
Launch
└─ Unlock Harbor storage
   ├─ Biometric OR Android device credential (PIN / pattern / password)
   └─ Wallet password when required
```

Keep unlock before wallet content. Harbor’s chosen quick-unlock rule is biometric **or** device credential; wallet encryption and recovery secrets remain protected by the wallet’s security policy.

</details>

## 2. Wallets home

<details open>
<summary><strong>BlueWallet pattern: wallet list, cards, recent activity, and scan</strong></summary>

<a id="wallets-home"></a>

```text
Wallets / Transactions home
├─ Top bar
│  ├─ + Add wallet
│  └─ Settings control
│     ├─ Tap → Settings
│     └─ Manage wallets action → reorder, rename, remove, search
├─ Wallets section / optional total wallet balance
│  └─ Horizontal wallet cards
│     ├─ Wallet name and balance
│     ├─ Pending activity / most recent transaction
│     └─ New wallet card
├─ Transactions section → recent activity across wallets
└─ Floating Scan action
   ├─ Scan QR
   ├─ Import an image / QR
   └─ Paste payment or PSBT data
```

BlueWallet’s small-screen home combines the wallet carousel and recent transactions on one scrollable screen. Selecting a card opens that wallet; the add-wallet control and Settings stay in the header. Total balance is optional. Harbor should use that same hub instead of its current five-tab bar.

**Harbor additions here:** show the active chain profile in a small, persistent badge; show total value in BTC, sats, and the chosen fiat currency; retain a single scan action that can route a payment QR to Send or a PSBT QR to signing/import.

</details>

## 3. Selected wallet screen

<details open>
<summary><strong>BlueWallet pattern: wallet hero, transaction list, persistent Send / Receive</strong></summary>

<a id="wallet-screen"></a>

```text
Selected wallet
├─ Wallet hero / header
│  ├─ Wallet name and wallet type
│  ├─ Balance; tap to cycle BTC → sats → fiat
│  ├─ Hide / show balance and copy balance
│  └─ Wallet options / details
├─ Transaction list
│  ├─ Pull to refresh
│  └─ Select transaction → transaction details
└─ Persistent bottom actions
   ├─ Receive
   └─ Send
```

Keep Send and Receive visible at the bottom of the selected wallet screen, including when there are no transactions. The wallet header can collapse to a compact name/balance while scrolling. A watch-only wallet can compose a transaction for external signing, but must not appear locally spendable.

**Harbor additions here:** show the chain profile and sync status; add entry points to Addresses, Coins / UTXOs, multisig policy, Silent Payments, PayNym, and vault policy from wallet options. Show fiat values alongside Bitcoin values wherever balances or transaction amounts appear.

</details>

## 4. Add, restore, and manage wallets

<details open>
<summary><strong>BlueWallet pattern: + Add wallet, wallet cards, and a separate manage screen</strong></summary>

```text
+ Add wallet
├─ Create Bitcoin wallet · local signer
│  ├─ Choose supported address type
│  └─ Optional advanced custom entropy (dice / coins)
├─ Restore / import wallet
│  ├─ Seed phrase (BIP39 or Electrum seed)
│  ├─ Descriptor / address / xpub / ypub / zpub
│  └─ QR or backup file
├─ Watch-only wallet
├─ Hardware wallet → watch-only descriptor + PSBT signing
└─ Multisig Vault
   ├─ Create policy and M-of-N threshold
   ├─ Add/import cosigners
   └─ Import / export coordination backup and QR

Manage wallets
├─ Search and reorder wallet cards
├─ Rename / remove wallet
├─ View wallet details, descriptor, and backup status
└─ Export or recover wallet
```

BlueWallet supports multiple on-chain wallet types and imports, including watch-only, multisig, Electrum formats, and hardware-assisted PSBT signing. Harbor keeps these entry points but omits Lightning.

**Current Harbor:** create/restore, hardware, watch-only, multisig, and Electrum-seed entry points exist. Each chain profile currently uses a separate app process/library and data directory; the wallet inherits the app’s active chain profile.

</details>

## 5. Send flow

<details open>
<summary><strong>BlueWallet pattern: tap Send from the wallet; add Harbor’s review and signer steps</strong></summary>

<a id="send-flow"></a>

```text
Selected wallet → Send
├─ Enter, paste, or scan recipient
├─ Add more recipients / batch outputs
├─ Enter amount or Max; show BTC / sats and fiat
├─ Choose fee target and rate
├─ Optional coin control: select, freeze, label, or reserve UTXOs
├─ Optional privacy method: Payjoin / coinjoin when available
├─ Advanced output data: OP_RETURN, with protocol and relay-policy limits shown
├─ Review transaction
│  ├─ Every destination and amount
│  ├─ Change address, inputs, locktime, and sighash
│  ├─ Fee and fee-rate explanation
│  └─ Warnings for network, dust, or relay-policy constraints
├─ Sign
│  ├─ Harbor local signer on supported profiles
│  ├─ Hardware signer / watch-only account → PSBT
│  └─ Multisig → collect required signatures
├─ PSBT exchange: animated QR, file, clipboard, or USB
├─ Import signed PSBT → inspect signatures → finalize
├─ View final transaction → show / save transaction QR or data
└─ Explicit final action: Broadcast, or save/export without relaying
```

BlueWallet’s Send entry supports scan, paste, and QR flows; its Bitcoin feature set includes RBF / CPFP, batch transactions, coin control, Payjoin, PSBT, hardware signing, and broadcasting signed transactions. Harbor keeps the mobile entry pattern and adds a Sparrow-level review before signing and a separate broadcast action.

**Harbor additions here:** fee modes for target blocks, mempool size, and recent blocks; privacy/efficiency coin selection; optional external broadcaster; transaction replacement or fee bump (RBF / CPFP); and no-relay export. Wasabi-style coinjoin belongs behind a clearly labeled privacy action, with coordinator and timing requirements shown before the user opts in.

Do not make a watch-only wallet look like it can sign. Harbor offers local single-signature signing on Testnet4, Regtest, Signet and Mainnet in both unified and single-profile builds, alongside watch-only, hardware and multisig signing. PSBT file/QR exchange supports a separate signer. Direct USB/HID signer support remains outside the app.

</details>

## 6. Receive flow

<details open>
<summary><strong>BlueWallet pattern: Receive opens from the persistent wallet action</strong></summary>

<a id="receive-flow"></a>

```text
Selected wallet → Receive
├─ Current / next receive address
├─ QR, copy, share, amount, and label
├─ Address details and derivation path
├─ Receive and change address list
├─ Offline address display
├─ Silent Payments receive code / address
└─ PayNym / payment code
```

Keep the address and QR as the primary screen content. Address labels, descriptor details, and the receive/change list are secondary actions. Silent Payments and PayNym should be visible where the user creates or shares a receive request.

</details>

## 7. Per-wallet options: addresses, coins, vaults

<details open>
<summary><strong>Harbor additions inside the selected wallet’s options</strong></summary>

```text
Wallet options / details
├─ Wallet details, descriptor, derivation, and keystore type
├─ Addresses
│  ├─ Receive / change list, labels, export
│  └─ Silent Payments / PayNym
├─ Coins / UTXOs
│  ├─ Balance, pending balance, and UTXO count
│  ├─ Inspect, label, freeze, reserve/release
│  ├─ Select / clear / export
│  └─ Send Selected → Send with chosen inputs
├─ Multisig policy
│  ├─ M-of-N threshold and cosigners
│  ├─ QR / file coordination backup
│  └─ Signature progress
├─ Vault policy
│  ├─ Liana recovery path and timelock
│  ├─ Revault-style deposit / unvault / cancel path
│  └─ Watchtower registration and status
├─ Backup / recovery / export
└─ Rename / remove
```

Watchtower monitoring and shared vault coordination need the Harbor companion or another configured service. Keep their state visible on the wallet’s Vault screen; do not make users navigate a separate phone app for ordinary Send / Receive.

</details>

## 8. Settings

<details open>
<summary><strong>BlueWallet pattern: a Settings list opened from the wallet hub</strong></summary>

```text
Settings
├─ General
├─ Currency
├─ Language
├─ Encrypt Storage / Security
├─ Network
├─ Tools
└─ About / diagnostics
```

Use the same flat mobile settings list as BlueWallet. Do not recreate Sparrow’s desktop File / View / Tools / Help menu bar or keep the old five-tab Harbor navigation.

### General

```text
General
├─ Privacy display: hide balances, temporary-screen privacy, do-not-track
├─ Clipboard behavior and scan preferences
├─ Total balance visibility
├─ Theme / accessibility / lock behavior
└─ Background behavior
```

### Currency

```text
Currency
├─ Fiat currency and exchange-rate source
├─ Bitcoin units: BTC / sats
├─ Tap-to-cycle or show fiat beside Bitcoin
└─ Apply fiat display across wallet cards, balances, receive, and Send review
```

### Encrypt Storage / Security

```text
Security
├─ Encrypt local wallet storage
├─ Set / rotate wallet password
├─ Quick unlock: biometric OR Android device credential
├─ Recovery phrase and backup access after re-authentication
├─ Multiple separately protected wallet stores (optional)
├─ Decoy wallet / password (optional; threat-model review required)
└─ Mainnet signer policy/status
```

### Network

<a id="network-settings"></a>

```text
Network
├─ Active chain profile · app-wide and always visible
│  ├─ Mainnet · Signet · Testnet4 · Regtest
│  └─ Switch profile → explicit chain name and confirmation
├─ Sync source
│  ├─ Neutrino / compact filters · default
│  ├─ Utreexo accumulator · optional
│  ├─ Public Electrum / private Electrum
│  ├─ User-run Electrum Personal Server / ElectrumX / Electrs
│  ├─ Block API
│  └─ Local or companion node · blocks-only option
├─ Server endpoint, authentication, TLS, and proxy
├─ Transport: clearnet · Tor · I2P · WireGuard peer
├─ Test connection and public-server privacy notice
├─ Transaction notifications
├─ External mempool provider · optional
├─ Broadcaster · optional and separate from block sync
├─ Headscale / known-peer permissions
├─ Data usage by connection and time period
└─ Mobile data: disabled by default; explicit warning and persistent opt-in
```

Keep chain profile, sync source, and transport as separate controls. A server switch changes the connection only. The chain profile selects the chain and isolated wallet data. Show that a public server can learn wallet queries. Blocks-only sync must not silently enable transaction relay.

### Tools

<a id="settings-tools"></a>

```text
Tools
├─ Sign / verify message
├─ Sweep private key
├─ Send to Many / batch payment
├─ Transaction and PSBT import/export
├─ PayNym and privacy actions
├─ Companion services
│  ├─ Watchtower setup / health
│  └─ On-chain merchant checkout service status (hosted by companion)
└─ Switch server shortcut · connection only
```

### About / diagnostics

Include version, support, logs, connection health, wallet self-check, and exportable diagnostics. Never include seeds or private keys in diagnostic exports.

</details>

## 9. Harbor feature placement at a glance

| Harbor feature | BlueWallet-shaped placement |
| --- | --- |
| Local signer, hardware wallet, watch-only, PSBT, multisig QR | Add wallet; selected wallet → Send / sign |
| Network profile, Neutrino, Utreexo, Electrum, node/API | Settings → Network |
| Tor, I2P, clearnet, WireGuard / Headscale peer | Settings → Network → Transport / peers |
| Blocks-only sync, external mempool, independent broadcaster | Settings → Network |
| Data accounting and persistent mobile-data override | Settings → Network → Data usage |
| Fiat beside BTC and sats throughout the app | Settings → Currency; wallet cards and transaction screens |
| Coin control, RBF, CPFP, Payjoin, coinjoin | Selected wallet → Send / Coins |
| Silent Payments and PayNym | Selected wallet → Receive / Addresses |
| Liana / Revault policy and watchtower | Selected wallet → Vault; companion connection in Network |
| BTCPay-style on-chain checkout | Tools → Companion services; service runs on the companion host |
| OP_RETURN data output | Send → Advanced output, bounded by consensus and relay policy |

## Scope and source notes

- The phone layout follows BlueWallet’s wallet-list home, card selection, wallet transaction screen, bottom Send / Receive actions, and Settings list. Harbor-specific controls are added within those screens.
- Current Harbor has **Home, Receive, Send, Coins, Settings** tabs. This draft replaces that navigation in the proposed design.
- The unified Android profile now enables local Mainnet signing. A current APK build and on-device sign-and-verify path still need runtime evidence.
- Lightning is excluded. No wallet UI should create Lightning wallets or invoices.
- BlueWallet source snapshot is pinned at `b4704d571ce6a3b2ee4e9d5194231417d80709f6`.

## Source map

### BlueWallet mobile reference

- [Wallets home, horizontal wallet cards, recent activity, and scan action](https://github.com/BlueWallet/BlueWallet/blob/b4704d571ce6a3b2ee4e9d5194231417d80709f6/screen/wallets/WalletsList.tsx)
- [Wallet transaction screen and fixed Send / Receive actions](https://github.com/BlueWallet/BlueWallet/blob/b4704d571ce6a3b2ee4e9d5194231417d80709f6/screen/wallets/WalletTransactions.tsx)
- [Settings list](https://github.com/BlueWallet/BlueWallet/blob/b4704d571ce6a3b2ee4e9d5194231417d80709f6/screen/settings/Settings.tsx)
- [Network settings entries](https://github.com/BlueWallet/BlueWallet/blob/b4704d571ce6a3b2ee4e9d5194231417d80709f6/screen/settings/NetworkSettings.tsx)
- [Wallet hub header and manage-wallet action](https://github.com/BlueWallet/BlueWallet/blob/b4704d571ce6a3b2ee4e9d5194231417d80709f6/screen/wallets/DrawerList.tsx)
- [BlueWallet Bitcoin features](https://bluewallet.io/features/)

### Harbor implementation context

- Settings and current network actions: [`crates/app/src/options.rs`](../crates/app/src/options.rs)
- Current pages and bottom-tab routing: [`crates/app/src/pages.rs`](../crates/app/src/pages.rs), [`crates/app/src/model.rs`](../crates/app/src/model.rs)
- Profile and network constants: [`crates/harbor-net/src/lib.rs`](../crates/harbor-net/src/lib.rs)
- Android profile isolation: [`android/unified/java/org/harbor/testnet/NetworkPicker.java`](../android/unified/java/org/harbor/testnet/NetworkPicker.java), [`android/unified/components.xml`](../android/unified/components.xml)
- Send and signer flow: [`crates/app/src/send.rs`](../crates/app/src/send.rs), [`crates/wallet-state/src/vault.rs`](../crates/wallet-state/src/vault.rs)
- Workflow and headless checks: [`crates/app/src/flow_tests.rs`](../crates/app/src/flow_tests.rs), [`crates/app/examples/harbor-headless.rs`](../crates/app/examples/harbor-headless.rs)
