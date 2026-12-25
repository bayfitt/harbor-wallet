# Harbor and Fruit Icon Language

The eight original sprites come from [bayfitt/fruit-icon-language at 316bd8a](https://github.com/bayfitt/fruit-icon-language/tree/316bd8a7575559e4d9975b2213d1d1da05a08924). The file `fruit-skin-variations.png` is the unchanged GitHub blob `1434c09217bd01a8464b9cd6c11079f51b2b7f3f`. Its original MIT notice is in [LICENSE](LICENSE). The wallet uses the original pink plus, refresh arrows, golden paper plane, folders, disk, search and gear artwork.

The upstream repository has a concept sheet. The additional 20 wallet-specific fruit forms in `harbor-fruit.png` were generated from that reference for Harbor. The lighthouse is used for both the Android launcher and watchtower. Buttons have text labels and separate pressed feedback. Black is the default canvas and system-bar color. White QR quiet zones stay independent of the theme.

Both source sheets and packed resources are versioned. Run `cargo run --locked --offline -p fruit-pack -- --check` to check the PNGs in the Slint and Android resource trees. Running without `--check` repacks the sprites deterministically using the checked-in crop coordinates. No graphics model, network access or image editor is needed to reproduce the packed assets.
