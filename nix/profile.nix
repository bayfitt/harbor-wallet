# Standalone data expression. Evaluates with Nix, Snix and Iets without a registry.
{ network ? "testnet4" }:
let
  profiles = {
    testnet4 = {
      applicationId = "org.harbor.testnet";
      genesis = "00000000da84f2bafbbc53dee25a72ae507ff4914b867c565be350b0da8bf043";
    };
    signet = {
      applicationId = "org.harbor.signet";
      genesis = "00000008819873e925422c1ff0f99f7cc9bbb232af63a077a480a3633bee1ef6";
    };
    regtest = {
      applicationId = "org.harbor.regtest";
      genesis = "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206";
    };
    mainnet = {
      applicationId = "org.harbor.mainnet";
      genesis = "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f";
    };
  };
in profiles.${network} // {
  inherit network;
  version = "1.0.0";
  realMoney = network == "mainnet";
  rust = "1.99.1";
  abi = "aarch64-linux-android";
  ndk = "27.1.12297006";
  buildTools = "36.0.0";
  minSdk = 30;
  targetSdk = 36;
  epoch = 1704067200;
  companionProfile = "server";
  phoneProfile = "android";
  observerEnabled = false;
  relayEnabled = false;
}
