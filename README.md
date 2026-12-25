# TreehouseLicensing v0.3.1 development candidate

Standalone C++17 licensing client for Treehouse Studios. The default is the
unchanged sandbox protocol for the DEVELOPMENT site. An explicit
`THS_BUILD_PRODUCTION=ON` build adds the verified v0.8.8 **owner-only production
pilot** protocol. It is not yet a public commercial distribution release.

## v0.3.1 candidate: Crammit Mac production client

- Adds the existing `crammit-mac` product code to production compatibility on
  macOS only. `crammit-win` remains rejected in production on both platforms.
- Uses the existing production endpoint, public pin, canonical receipt, machine
  hash domain, three-machine limit, and per-product receipt storage. Sandbox
  keys, receipts and credentials cannot authorize production.
- Offline fixture tests cover product/platform/machine isolation, request and
  response shape, cancellation and receipt storage separation. They make no
  live calls and do not modify installed licence files.
- This change **does not enable server access**, issue a production key, or
  permit checkout. A separately gated server owner-pilot change must be
  reviewed and tested first; multi-customer release identity handling and
  legacy customer recovery remain outstanding.

## v0.3.0: production pilot (compile-time separation)

- Production pins Ed25519 public key
  `24cda1732fd68174b609f76fc9a7f18b6229707e90522e502c74e868ee990188`.
  The production verifier's public interface accepts no custom public pin.
- Production endpoint: HTTPS live site, `/ths-production/v1/`. No development
  Basic Auth parameters, sandbox key prefix, sandbox endpoint or sandbox pin
  compiled into production source paths.
- Production accepts only `THS-PROD-` keys, signed canonical production receipts,
  Filther and Granmaster (and client-side Crammit Mac compatibility in the
  v0.3.1 candidate), and the server's pilot three-machine allowance.
  The machine hash domain and `Licensing/production-v1` receipt directory
  differ from sandbox; a VST3/AU pair uses one native machine identity and receipt.
- Production `LicensingSession::perform(op, key, options)` never accepts
  developer credentials. Offline verification remains independent of
  online server status and never trusts preset or UI state.
- Production default is OFF, and production and sandbox binaries are separate.
  The sandbox CLI is deliberately not built in production mode.

Test the production library natively on macOS:

```sh
cmake -S . -B build-production-tests -DCMAKE_BUILD_TYPE=Release \
  -DTHS_BUILD_PRODUCTION=ON -DTHS_BUILD_CLI=OFF -DBUILD_TESTING=ON \
  -DCMAKE_PREFIX_PATH="$(brew --prefix openssl@3);$(brew --prefix curl);$(brew --prefix jsoncpp)" \
  -DOPENSSL_ROOT_DIR="$(brew --prefix openssl@3)" \
  -DCURL_ROOT="$(brew --prefix curl)"
cmake --build build-production-tests --parallel
ctest --test-dir build-production-tests --output-on-failure
```

The protocol tests use an isolated executable built with an ephemeral key
constructor. The actual library target does not include that constructor.
The pinned-interface test links the actual production library. Neither test
contacts the live server or writes to the installed licence directory.

The existing sandbox tests continue to run in a separate build directory
with `THS_BUILD_PRODUCTION=OFF`. Do not reuse the same CMake build directory
for sandbox and production. The server pilot currently permits one owner
licence per product. Before general multi-customer production release,
verify release operations against the specific stored licence identity,
finalize customer issuance/recovery, and audit signed dependencies and
installer payloads. Permanent offline receipts do not become revocable
when the server is switched off.


## v0.2.1: worker cancellation

No server protocol, receipt format, machine identity, storage path or existing
CLI workflow changes. The new trailing optional `RequestOptions` parameter
on `SandboxClient::request` and `LicensingSession::perform` defaults to the
previous 10-second connect and 90-second total timeouts. Rebuild all callers
against the new static library (source compatible, not binary compatible).

For GUI workers, supply an atomic cancellation flag and shorter timeouts:

```cpp
// Owned by the worker controller; initialize before starting the worker.
std::atomic_bool cancel{false};
// Run on the worker; key and credentials must remain alive for the call.
auto outcome = session.perform(Operation::activate, key, devUser, devPassword,
                              RequestOptions{&cancel, 5000, 15000});
// On shutdown, the owner sets cancel.store(true), then joins the worker.
// The flag and session must remain alive until the worker has returned.
```

Cancellable transfers require libcurl with async DNS support. The network
worker checks cancellation between multi-handle polls (at most 100 ms
poll waits). Connection/overall timeouts are positive milliseconds capped at
10,000/90,000 respectively; connect must not exceed overall timeout.
Cancellation is best effort: DNS/TLS/library cleanup or local disk I/O may
still delay return. Do not join on the audio thread or detach a worker that
can execute code from an unloaded plug-in. A cancelled/unconfirmed response
does not prove that the server did not commit the operation. No automatic
retry; a subsequent explicit activation on the same machine is idempotent.
If a complete response arrives before cancellation is observed, it is processed
normally. Existing local receipts remain unchanged for cancelled/unconfirmed
operations, while confirmed success retains normal receipt save/release behavior.
Serialize operations for the same product/machine across plug-in instances.

## Native identity milestone

- C++ static library, CMake target `Treehouse::Licensing`.
- Native HTTPS client for activate, validate, deactivate (no automatic retries).
- Offline Ed25519 verifier compatible with the PHP v0.8.1/v0.8.2 signed receipt.
- Receipt-only local persistence, verified before write and again before use.
- Standalone console executable; no changes to Filther, Granmaster or Crammit.
- Native hardware identity on macOS and Windows; explicit synthetic test mode
  remains identical to the existing Python simulator.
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

Expected: 40/40 tests on macOS and Linux. Native Apple Silicon build is fine;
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

Expected: 39/39 (POSIX permission/symlink test excluded).
Windows implementation relies on the local user's profile ACLs; Windows
build, runtime behavior and installer dependency packaging still need testing.

## Native machine identity

The new `nativeMachine(label)` API returns an optional Machine. macOS reads
IOPlatformUUID from IOKit; Windows reads the SMBIOS 2.6+ system UUID via
GetSystemFirmwareTable. The raw UUID is not sent to the server or stored on
disk. It is canonicalized to lower-case hyphenated form and hashed using
SHA-256 over the exact UTF-8 string
`ths-native-machine-v1|<macos or windows>|<canonical UUID>`.
The existing sandbox server hashes this fingerprint again as before. No server
update is required. Do not change this domain or canonicalization without an
identity migration plan.

The machine name is purely descriptive, not part of the fingerprint. No disk
serial number, MAC address, or hostname is included. Missing, malformed,
all-zero or all-FF UUIDs fail closed; no synthetic fallback is selected.
Linux supports the parser/cryptography tests only. The native identifier is
not hardware attestation: firmware changes, hardware replacement, VM cloning
or spoofing can change or duplicate it. We have not verified all hardware
configurations or OS-reinstallation scenarios. Synthetic receipts from v0.1.0
still work only in explicit synthetic mode; they are not automatically
migrated to native mode. Release old synthetic test slots when no longer needed.

## Live sandbox native-client test

Only after the automated tests pass on your Mac:

1. In development WordPress, enable Desktop API for existing order 7.
   Keep real fulfillment and automatic sandbox checkout off.
2. Run `./build/ths-licensing-cli`.
3. Press Return for Filther, Return for native mode, and Return for the
   generic machine name. Record the displayed fingerprint locally for the
   stability test. Current local status should say no valid sandbox receipt.
   Explicit synthetic mode (s) remains available to test older receipts.
4. Choose **a** to activate. Enter the saved current THS-SBX licence key in
   hidden input; enter the DEVELOPMENT HTTP Basic Auth username/password
   when prompted, not WordPress or PayPal credentials. Expected network
   HTTP 200 active, slots 3/3 (previously 2/3 with test machine released),
   signature verified, locally stored receipt, offline VERIFIED.
5. Choose **o** to check the receipt without contacting the server. Quit
   with q. Restart the executable and accept the same defaults. It should
   show OFFLINE VERIFIED immediately, before asking for credentials.
   Restart again with a different machine name; the fingerprint and existing
   offline authorization should remain the same. If you activate this same
   native machine again, it must not consume another slot.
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

auto machine = nativeMachine();
// Handle unavailable identity without granting access.
if (!machine) return; // from a void test/worker function
LicensingSession session(Product::filther, *machine,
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
processes changing the same slot and local file are not coordinated by this release.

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

This is a sandbox prototype, not a production licensing system. Native machine identity is now implemented. The synthetic
fingerprint is limited to explicit compatibility testing. Next: actual macOS
and Windows verification, change/reinstall policy, UI/workers for licensing,
production endpoint/key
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
40/40 unit tests pass with normal compiler warnings enabled. A separate
loopback-only harness exercised the same multi-transfer helper: a completed
transfer returned normally, and a deliberately stalled transfer was cancelled
after approximately 300 ms. The three added unit tests cover pre-cancellation
and preserving an existing receipt, invalid timeouts, and rejection of a
server-supplied cancellation status. No live sandbox request was sent for
v0.2.1; the v0.2.0 live macOS activation/deactivation workflow was previously
verified. CMake build and live GUI teardown on macOS, and Windows build/runtime
testing, remain to be done. No real credentials or receipts are included.
