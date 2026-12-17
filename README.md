# TreehouseLicensing v0.1.0

Standalone C++17 sandbox licensing client for Treehouse Studios.
Works with Treehouse Software Manager **v0.8.2** on the DEVELOPMENT site.
Not a production entitlement engine. Do not distribute with a retail plug-in.

## First milestone

- C++ static library, CMake target `Treehouse::Licensing`.
- Native HTTPS client for activate, validate, deactivate (no automatic retries).
- Offline Ed25519 verifier compatible with the PHP v0.8.1/v0.8.2 signed receipt.
- Receipt-only local persistence, verified before write and again before use.
- Standalone console executable; no changes to Filther, Granmaster or Crammit.
- Synthetic test fingerprint identical to the existing Python simulator.
- No licence key or Basic Auth password is persisted by the library/CLI.
- Sandbox public key independently pinned from development administrator output,
  checked against the prior receipt's key ID. Never use a response-supplied key.

OpenSSL supplies the Ed25519 and SHA-256 primitives, libcurl supplies HTTPS,
and JsonCpp supplies strict JSON parsing. The caller owns the decision to
authorize a sandbox test feature; the library never touches an audio thread.
The production protocol and key will be distinct.

## macOS build

Before the first build, make sure the dependencies exist. Homebrew example:

```sh
brew install cmake openssl@3 curl jsoncpp
```

From the source directory:

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_PREFIX_PATH="$(brew --prefix openssl@3);$(brew --prefix curl);$(brew --prefix jsoncpp)" \
  -DOPENSSL_ROOT_DIR="$(brew --prefix openssl@3)" \
  -DCURL_ROOT="$(brew --prefix curl)"
cmake --build build --parallel
ctest --test-dir build --output-on-failure
./build/ths-licensing-tests
```

Expected: 27/27 tests on macOS and Linux. Native Apple Silicon build is fine;
do not attempt universal binaries until all dependency architectures are
available. The unit tests require no internet, WordPress, PayPal, API access,
licence key, or development password.

## Windows build (not yet verified)

Use Visual Studio 2022 C++ desktop development tools, CMake 3.20+, and vcpkg.
Install compatible OpenSSL 3, curl 7.85+, and JsonCpp 1.9+ for the same
architecture/toolchain (e.g. x64-windows).

```powershell
vcpkg install openssl:x64-windows curl:x64-windows jsoncpp:x64-windows
cmake -S . -B build -A x64 -DCMAKE_TOOLCHAIN_FILE="$env:VCPKG_ROOT/scripts/buildsystems/vcpkg.cmake"
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure
.\build\Release\ths-licensing-cli.exe
```

Expected: 26/26 (POSIX permission/symlink test excluded).
Windows implementation relies on the local user's profile ACLs; Windows
build, runtime behavior and installer dependency packaging still need testing.

## Live sandbox native-client test

Only after the automated tests pass on your Mac:

1. In development WordPress, enable Desktop API for existing order 7.
   Keep real fulfillment and automatic sandbox checkout off.
2. Run `./build/ths-licensing-cli`.
3. Press Return for Filther, Return for label Desktop API Mac, Return for
   generated fingerprint (if you used the same defaults with the Python client).
   Current local status should say no valid sandbox receipt.
4. Choose **a** to activate. Enter the saved current THS-SBX licence key in
   hidden input; enter the DEVELOPMENT HTTP Basic Auth username/password
   when prompted, not WordPress or PayPal credentials. Expected network
   HTTP 200 active, slots 3/3 (previously 2/3 with test machine released),
   signature verified, locally stored receipt, offline VERIFIED.
5. Choose **o** to check the receipt without contacting the server. Quit
   with q. Restart the executable and accept the same defaults. It should
   show OFFLINE VERIFIED immediately, before asking for credentials.
   For an explicit offline test, disconnect Wi-Fi after activation and
   restart/choose o; no network or clock check is needed. Reconnect for d.
6. After reconnecting, choose **d**, confirm yes and enter the credentials
   again if requested; HTTP 200 released, slots 2/3 and local receipt
   removed. Restart should show no valid receipt.
7. Disable the Desktop Sandbox API again. Check historical sales totals
   remain USD 34,998.72 / estimated CAD 46,024.35 / 1,400 purchases.

The CLI has a separate `v` command for online status, but online validation
is NOT required for indefinite local authorization. The signed receipt has
no expiration. Existing offline copies cannot be revoked remotely; releasing
a slot removes this local copy only after server confirmation. If the server
operation succeeded but local persistence/removal failed, the CLI says so;
manually repeat the same action with the same fingerprint to recover. No
new PayPal purchase or claim email is needed.

The receipt is saved under a dedicated per-user directory on macOS:
`~/Library/Application Support/Treehouse Studios/Licensing/sandbox-v1/`.
Windows uses LocalAppData. The signed receipt is not a secret key. On POSIX,
the dedicated leaf directory is private and receipt files are mode 0600;
writes use private temporary files and rename after flush. On Windows,
storage inherits the user's local profile ACL; use of Windows DPAPI/Keychain
for any future secrets is a separate design decision. A supplied receipt
directory must be dedicated to this library and absolute.

## Use in host code later

```cpp
#include "treehouse/licensing.hpp"
using namespace treehouse::licensing;

auto machine = testMachine(Platform::macos, "Desktop API Mac");
LicensingSession session(Product::filther, machine,
                         ReceiptStore(ReceiptStore::defaultDirectory()));
auto sandboxAuthorization = session.offlineStatus(); // local disk + crypto only
// On an explicit user action on a background worker:
// auto outcome = session.perform(Operation::activate, key, devUser, devPassword);
```

Host CMake: `add_subdirectory(path/to/TreehouseLicensing)` then link
`Treehouse::Licensing`. Disable CLI/test targets in a plug-in build using
`THS_BUILD_CLI=OFF` and `BUILD_TESTING=OFF` (be mindful of host-wide options).
All operations including offlineStatus perform allocations and possibly disk
I/O; none is real-time safe. Publish only a precomputed authorization flag
to the audio thread. Do not block the audio thread waiting for networking.
Serialize operations for one machine/product in the host; concurrent
processes changing the same slot and local file are not coordinated by v0.1.0.

This build hard-codes the development endpoint and public key.
The protocol requires canonical padded standard Base64, signs the exact
domain prefix plus Base64 JSON using Ed25519, then verifies the signature
before interpreting claims. It independently matches product, platform,
typed positive IDs, pinned key identifier, machine hash, valid UTC timestamp,
and explicit JSON null expiry. It doesn't use the activation timestamp as a
clock check. TLS certificate and hostname verification are enabled and redirects
and environment proxies are disabled. No credentials in command-line arguments
or URLs; the CLI retains entered credentials only during its process lifetime
(best-effort normal memory handling, not a hardened secret vault).

## Remaining work before shipping

This is a sandbox prototype, not a production licensing system. The synthetic
fingerprint is intentional for exact compatibility testing and does not
identify or authenticate actual hardware. Next: native machine identity and
change/reinstall policy, UI/workers for licensing, production endpoint/key
provisioning and independent security review, platform-specific secure
storage as needed, code signing and dependency packaging. Perpetual offline
authorization cannot be instantly revoked, and no local-only licensing
mechanism prevents all binary tampering. Keep the test server credentials
out of distributable binaries. The trusted production public key must be
provisioned independently. Never grant production audio entitlement based
on a sandbox receipt. Obtain and comply with third-party dependency licences
when distributing binaries.

## What was verified for this archive

Direct Linux C++17 build with OpenSSL 3, libcurl 8 and JsonCpp 1.9.6:
27/27 unit tests pass with normal compiler warnings enabled and with
AddressSanitizer/UndefinedBehaviorSanitizer (leak detection disabled).
CLI offline smoke test passed. The actual earlier server-issued Filther
sandbox receipt verified successfully under the pinned key and matching
simulated fingerprint; no real receipt is included in the archive.
CMake itself was unavailable in the build environment, so the CMake build,
macOS/Windows compilation and native live HTTPS exchange remain to be tested.
