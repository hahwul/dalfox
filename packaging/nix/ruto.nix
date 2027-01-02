# Pin the upstream CLI for the development shell only.
{ stdenvNoCC, fetchurl }:
let
  version = "0.2.0";
  assets = {
    aarch64-darwin = {
      platform = "osx-arm64";
      hash = "sha256-n5pIccpgrNoC2q++V/JcJ151F5c1vJme3SllhH038uU=";
    };
    x86_64-darwin = {
      platform = "osx-x86_64";
      hash = "sha256-wCsxEnmqjgUX8+SHfCudwWc1A8LGJfNvadQi6siV29Y=";
    };
    aarch64-linux = {
      platform = "linux-arm64";
      hash = "sha256-EqwoWn8dDdv3JpDV5GAyu7QVVbmGN49tRPHHkUyOFo8=";
    };
    x86_64-linux = {
      platform = "linux-x86_64";
      hash = "sha256-IGK3Vb23cmnEruhpCsjT9aBUa00YVTE7+XMSQp0stJQ=";
    };
  };
  asset = assets.${stdenvNoCC.hostPlatform.system};
in
stdenvNoCC.mkDerivation {
  pname = "ruto";
  inherit version;
  src = fetchurl {
    url = "https://github.com/hahwul/ruto/releases/download/v${version}/ruto-v${version}-${asset.platform}.tar.gz";
    inherit (asset) hash;
  };
  # Keep the upstream macOS signature and static Linux executable intact.
  buildCommand = ''
    tar -xzf "$src" --strip-components=1 "ruto-v${version}-${asset.platform}/ruto"
    install -Dm755 ruto "$out/bin/ruto"
  '';
}
