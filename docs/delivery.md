# Delivery and release

The seven SDK targets are x86_64/aarch64/armhf Linux with glibc or musl, plus
arm64-apple-darwin. Each libcbor-VERSION-TARGET.tar.gz contains public C headers,
static and shared libcbor, relocatable CMake/pkg-config metadata, docs and MIT
license. Shared ABI is 0, independent of repository release version.

Additional products: libcbor-VERSION.tar.gz source;
libcbor-lua-VERSION.tar.gz facade source; libcbor-VERSION-1.rockspec; and
libcbor-VERSION-1.src.rock. libcbor-VERSION-CHECKSUMS is the complete upload
inventory. PJK/libcbor and upstream Lua binaries are not bundled in these products.

## Installed dependencies

Install lonejson 0.50.0 or newer with ABI 29 and its `jwt` component. CMake
requires CpktCore 0.8.0 or newer and resolves OpenSSL 3.6.5 or newer from the
selected cpkt SDK. The `c89cbor` pkg-config package requires lonejson and
`lonejson-jwt` 0.50.0 or newer and `libcrypto` 3.6.5 or newer.

Shared libcbor loads lonejson and libcrypto at runtime. Static consumers
receive the dependency list through the installed build metadata. Release
builds verify their exact inputs against the [acquisition pins](provenance.md).
See [Lua installation](lua.md#install-and-load) for source-rock prerequisites.

## Verify and release

`make package` stages one target/configuration via CMake install and writes a
scoped binary checksum under build/package. `make package-verify` extracts that
archive into a relocated path, checks architecture, ABI, exports, privacy,
metadata and real static/shared consumers. Target consumers execute on selected
Linux runners. GNU tar/gzip use stable order, timestamps, owners and gzip headers.

`make package-source` uses this owning repository's indexed sources, injecting
VERSION/RELEASE_MANIFEST. Stage new source files before preparation. Source smoke
extracts independently and rebuilds/tests with fresh local generated state;
it does not borrow the parent checkout's dependencies or binaries. `make matrix`
uses that reconstruction as its native Release lane: it builds/tests C and Lua,
packages and relocates the native SDK there, and exports only the verified archive
and its binary checksum. The remaining six target lanes run in the owning checkout;
the native library is not built a second time there.
The global verified archive cache can supply raw inputs. A checkout-local cache
override is remapped to the reconstructed source's own `.cache/shared`.

Preparation stays on one feature branch, with an explicit candidate VERSION if
needed. No release, signing, squash to trunk, tag or push is implicit in building.
The release tag supplies the SDK package version. Downstream builds can pin that
release's target archive and SHA-256 during acquisition. CMake discovery accepts
baselines from 0.1.0 through the installed SDK's release version. A development
SDK below 0.1.0 can be selected by its own version.
For release, follow the lifecycle skill: squash verified work onto resolved local
default branch, let the engineer amend/sign, verify signature and exact lightweight
vX.Y.Z tag on that commit, then run `make release` without overrides. Its identity
gate runs before clean/build. A failure stops the release; fixes require a new
iteration. Remote refs remain unchanged. No script pushes or publishes artifacts.

`make prerelease` supplies local preparation checks. Runtime evidence is six Linux
targets on this Linux host; Darwin release evidence uses local osxcross
compilation, linking and artifact inspection.

The Darwin deployment baseline is macOS 15.
The `Native macOS diagnostics` GitHub Actions workflow runs `make check-darwin`
on branch pushes and manual dispatch. It records the tested commit and retains
test/configure logs for seven days. Its pinned public cpkt helper collection and
verified dependency archives prepare a fresh Apple Silicon/Xcode native build.
These hosted checks supply development runtime diagnostics and upload only logs.
They are separate from release gates and publication. Local osxcross continues
to supply Darwin release artifacts and release proof.
`make prerelease-hardening` separately runs native sanitizers, memory checks,
the rootless reference peer and resumable longer fuzz campaigns. It is not part
of `make release`; see [hardening](hardening.md).
`make package-lua-verify` verifies the source rock's exact nested source and
rockspec, rebuilds both entrypoints against the extracted native SDK and runs
all registered Lua tests, including lifetime and GC cases, against each extracted
module. Its runner uses the extracted native SDK and a checkout-owned Lua runtime;
it does not rebuild the native library.

Every SDK and source product ships the root README, its linked guides,
LuaLS declarations, examples and license with relative paths preserved. SDK
documentation lives under `share/doc/C89Cbor`; Lua CMake installs use
`share/doc/C89CborLua`. The Lua archive and source rock carry the same README
as the full source. LuaRocks installs the complete documentation tree in the
rock's `doc` directory. Package verification traverses local links recursively,
and installed-SDK consumers compile and run its C example. Lua verification runs
its Lua example and compares editor declarations with the loaded module.
`make package-checksums`
verifies the complete inventory.
