#!/usr/bin/env bash
set -euo pipefail
source "$(dirname -- "$0")/workspace.sh"
target=${1:?usage: deps.sh TARGET}
component=${2:-lonejson}
if [[ $component == lonejson ]]; then
  case "$target" in
  x86_64-linux-gnu) digest=cd8b36af506ed9d32aadee112025776830aa45e2bb1f61bd97affda024840eae ;;
  x86_64-linux-musl) digest=9f3b467128d7b8a71ea9a1987a9e19ea567804044a825dabab42f8d698908e97 ;;
  aarch64-linux-gnu) digest=9b63d1043a4be39d8a4b7216ccb42fa9d4dae69f70db4646a0b6b9f9549aa39c ;;
  aarch64-linux-musl) digest=bf16fbbf64d283f05f766e62f8ac48dfe25901ea594982a76ae4778033334287 ;;
  armhf-linux-gnu) digest=7ad60cf61257bfefc41fe791cd4a5210a2cf6ae6149a9867ecabc3d129be3dbd ;;
  armhf-linux-musl) digest=9c83fe6bdc1700c3305b31e961e971b163de1225292f0b7613f11fbdabc89bed ;;
  arm64-apple-darwin) digest=16d3ba3baf96cf433c78ba205eb972bd1c28a07a55474b41a181f35214ac4e87 ;;
  *) printf 'Unsupported target: %s\n' "$target" >&2; exit 1 ;;
  esac
  name=liblonejson-0.53.1-$target
  url=https://github.com/c89systems/lonejson/releases/download/v0.53.1/$name.tar.gz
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
