# Pin the upstream CLI for the development shell only.
{ stdenvNoCC, fetchurl }:
let
  version = "0.1.0";
  assets = {
    aarch64-darwin = {
      platform = "osx-arm64";
      hash = "sha256-jVryvgpjalUgqRB84JreoKKHkmMHyiy1fQ+Pe8GfkZc=";
    };
    x86_64-darwin = {
      platform = "osx-x86_64";
      hash = "sha256-o5MGsbU0XwFrQjLQFZoOA+O5FnczYLXorh/Mm1yDCRM=";
    };
    aarch64-linux = {
      platform = "linux-arm64";
      hash = "sha256-stnPwj1m4nJGquZMCYBx3XX5mk0VF0PiEUzPghB0XsQ=";
    };
    x86_64-linux = {
      platform = "linux-x86_64";
      hash = "sha256-KbJe5Exoyvmjk+Yqr5lBy8onDR0GO1WzfvpOb4WqnhE=";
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
