#!/usr/bin/env bash
set -euo pipefail
source "$(dirname -- "$0")/workspace.sh"
target=${1:?usage: deps.sh TARGET}
component=${2:-lonejson}
if [[ $component == lonejson ]]; then
  case "$target" in
  x86_64-linux-gnu) digest=027df3144203d42a9a46636d8979742d4c5dc48885a40545df5c3c8f874bf74e ;;
  x86_64-linux-musl) digest=677dc4cd1ce94f44e96b6137ebf4191f979193d754e374da8e3bb1d0869efeab ;;
  aarch64-linux-gnu) digest=30bf2990cc8c605c789aa18dc51d3b47b73d5dc8b95307d0dbe815eac5b578fd ;;
  aarch64-linux-musl) digest=f6f8f158f813e701b09f655307f6322bffafbe297ea5a1c3f0650aeb52c6cb45 ;;
  armhf-linux-gnu) digest=9fe955a3bcb11d168047df88281fb1e9f9c45bb3967618fc1703408ec8a12135 ;;
  armhf-linux-musl) digest=b9a9d13d4f734cf3f54d22ce283f7a3830fc5767129c605d8139bcf66a3c9108 ;;
  arm64-apple-darwin) digest=0a480ec6c4703e37f6371725e481f925d2841f5d2316d166a6c50e223032ed9e ;;
  *) printf 'Unsupported target: %s\n' "$target" >&2; exit 1 ;;
  esac
  name=liblonejson-0.52.0-$target
  url=https://github.com/c89systems/lonejson/releases/download/v0.52.0/$name.tar.gz
elif [[ $component == cpkt ]]; then
  case "$target" in
  x86_64-linux-gnu) digest=7a9f2c1de42beec5fb324ac9c8b5a8005c17fb98003d9625eb5ad5ad228ba941 ;;
  x86_64-linux-musl) digest=9f768f99fa1933adfa0ae5fa8d8f13d1b0c9136047adc72e36a1970d7932772e ;;
  aarch64-linux-gnu) digest=fd34aaefe2642f548990c7c53d2463e8104004d8e55e38bc2ba63399b28fee43 ;;
  aarch64-linux-musl) digest=533e75c266416a721bad6dd50126d25575c776e663b8d32686f491fdff80451b ;;
  armhf-linux-gnu) digest=4066a6fba75cc48baead943431be0b6fb55a290a48ed8b1405f9e068de5e10d0 ;;
  armhf-linux-musl) digest=f0412151082a3e99f141dd19f0a8040ba1c507695f6df270e72aa4b62e2c58c5 ;;
  arm64-apple-darwin) digest=25e912cf05614810de3c4d8afbde0bad9dd9033a87443256aef6073f1a432b62 ;;
  *) printf 'Unsupported target: %s\n' "$target" >&2; exit 1 ;;
  esac
  name=cpkt-0.8.0-$target
  url=https://github.com/c89systems/cpkt/releases/download/v0.8.0/$name.tar.gz
elif [[ $component == lua ]]; then
  digest=1c4b4068d67061f2a2231ad2b5422e77acea1487ea9890f6320af614f4373dce
  name=lua-5.5.1
  url=https://www.lua.org/ftp/$name.tar.gz
else
  printf 'Unsupported dependency: %s\n' "$component" >&2; exit 1
fi
archive=.cache/archives/$name.tar.gz
prefix=.cache/deps/$name
c89_owned_path "$archive"; c89_owned_path "$prefix"; c89_owned_path "$prefix.tmp"
bash scripts/archive.sh "$url" "$digest" "$archive"
mkdir -p .cache/deps
if [[ ! -d "$prefix" ]]; then
  mkdir -- "$prefix.tmp"
  trap 'rm -rf -- "$prefix.tmp"' EXIT
  tar -xzf "$archive" --same-permissions -C "$prefix.tmp" --strip-components=1
  mv -- "$prefix.tmp" "$prefix"
fi
