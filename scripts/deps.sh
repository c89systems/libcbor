#!/usr/bin/env bash
set -euo pipefail
source "$(dirname -- "$0")/workspace.sh"
target=${1:?usage: deps.sh TARGET}
component=${2:-lonejson}
if [[ $component == lonejson ]]; then
  case "$target" in
  x86_64-linux-gnu) digest=3f6df6f526ca41a38b467b6044b14b147647658ee99918825e389a5c7bd42ebd ;;
  x86_64-linux-musl) digest=a5c821789c20ffcb2de861baab36eec8c72927747a98f6220ed9e1df02ebd9c7 ;;
  aarch64-linux-gnu) digest=d0d83c3ddaf57164ee7b21b3766118fc6925c96ccecd8814a5d4974ef7c7c50e ;;
  aarch64-linux-musl) digest=199d3af688701dce9dac5b0e0c86768d6b610d6d0a3f0b061008c955c5cf3d01 ;;
  armhf-linux-gnu) digest=409f2169bf240368215ac7f9a30e6e47c8f2a26375e83914fa7b4f473da80dfb ;;
  armhf-linux-musl) digest=a786123ac584984cbdf5afe4b7f0df062911e89b60befd7694df2c2c4d3dad5b ;;
  arm64-apple-darwin) digest=8a77aea82ee59ab40ef609dd258c331c5c9adbea7b862a4ddb5ac9912d3a5eea ;;
  *) printf 'Unsupported target: %s\n' "$target" >&2; exit 1 ;;
  esac
  name=liblonejson-0.54.0-$target
  url=https://github.com/c89systems/lonejson/releases/download/v0.54.0/$name.tar.gz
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
