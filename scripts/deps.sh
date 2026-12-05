#!/usr/bin/env bash
set -euo pipefail
source "$(dirname -- "$0")/workspace.sh"
target=${1:?usage: deps.sh TARGET}
component=${2:-lonejson}
if [[ $component == lonejson ]]; then
  case "$target" in
  x86_64-linux-gnu) digest=71711c22fdfbc9e8eb8505b3fdb3e7d8a37e6ffbb9415b8a1c9a3c97dcf610f1 ;;
  x86_64-linux-musl) digest=8584e1e50a644e8a4c494ac525d109587bf4f66dbce8491470915e43fcab2d73 ;;
  aarch64-linux-gnu) digest=e8efdcc701737638dc07544b031ed118af068a24754bbdb011be9409e6d450d5 ;;
  aarch64-linux-musl) digest=64b43aaaf616243b76aea5aeaac326d3c7cd00d38303d0217338946457d7825f ;;
  armhf-linux-gnu) digest=f50f034612b07c8850952566e4e2adb1c0ee8a72fd2e7359f499508b74aeead2 ;;
  armhf-linux-musl) digest=4e2e9c278662cd79caa57b92b162f3243264191e0ece6ed2b81a40929507ed86 ;;
  arm64-apple-darwin) digest=76379260d330092d64e3121ca74462e60e842fd6ec27fa5f0250e0cce7d20739 ;;
  *) printf 'Unsupported target: %s\n' "$target" >&2; exit 1 ;;
  esac
  name=liblonejson-0.53.0-$target
  url=https://github.com/c89systems/lonejson/releases/download/v0.53.0/$name.tar.gz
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
