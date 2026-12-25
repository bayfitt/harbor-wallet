{
  description = "Harbor native Rust companion, no relay enabled";
  inputs.nixpkgs.url = "github:NixOS/nixpkgs/39b5f66b5e5b20ccd09f8bb68dfb44126068fe94";
  outputs = { self, nixpkgs }:
    let
      systems = [ "x86_64-linux" "aarch64-linux" ];
      each = nixpkgs.lib.genAttrs systems;
      mkPackage = pkgs: network:
        let
          profile = import ./nix/profile.nix { inherit network; };
        in pkgs.rustPlatform.buildRustPackage {
          pname = "harbor-${network}";
          inherit (profile) version;
          src = pkgs.lib.cleanSourceWith {
            src = ./.;
            filter = path: type:
              let n = baseNameOf path; in
              !(builtins.elem n [ ".git" ".local" "dist" "target" "result" ".env" ])
              && !(pkgs.lib.hasSuffix ".log" n);
          };
          cargoLock.lockFile = ./Cargo.lock;
          cargoBuildFlags = [ "-p" "companion" "-p" "transport" "-p" "harbor-publish" "-p" "sync-engine" "--bins" ];
          cargoTestFlags = [ "-p" "companion" "-p" "transport" "-p" "harbor-publish" "-p" "sync-engine" "--lib" ];
          buildFeatures = [ "companion/observer" "companion/broker" "transport/onion-host" "harbor-net/${network}" ];
          env.SOURCE_DATE_EPOCH = toString profile.epoch;
          postInstall = ''
            "$out/bin/companion" relay-ack | grep -Fi ${network} >/dev/null
            "$out/bin/harbor-onion" check recovery >/dev/null
            "$out/bin/harbor-onion" check clawback >/dev/null
            "$out/bin/harbor-publish" --help >/dev/null
          '';
          meta.license = pkgs.lib.licenses.mit;
        };
    in {
      packages = each (system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
          all = nixpkgs.lib.genAttrs [ "testnet4" "mainnet" "signet" "regtest" ] (mkPackage pkgs);
        in all // { default = all.testnet4; });
      checks = each (system: { inherit (self.packages.${system}) testnet4; });
      devShells = each (system:
        let pkgs = nixpkgs.legacyPackages.${system}; in {
          default = pkgs.mkShell { packages = with pkgs; [ rustc cargo clippy rustfmt jq git curl ]; };
        });
    };
}
