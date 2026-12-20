#pragma once

#include <atomic>
#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>

namespace treehouse::licensing {

// Exactly one protocol is compiled into each library. Production has a
// separate pin, endpoint, machine-hash domain, key prefix and receipt directory.
#ifdef THS_PRODUCTION_LICENSING
inline constexpr std::string_view productionPublicKey =
    "24cda1732fd68174b609f76fc9a7f18b6229707e90522e502c74e868ee990188";
inline constexpr std::string_view receiptDomain = "THS-PRODUCTION-ACTIVATION-V1.";
inline constexpr std::string_view activePublicKey = productionPublicKey;
#else
inline constexpr std::string_view sandboxPublicKey =
    "e95fdede8c10039d9bd3f3a9a5ad5ee2783fdabe59587264712b221d3ea4a7a3";
inline constexpr std::string_view receiptDomain = "THS-SANDBOX-ACTIVATION-V1.";
inline constexpr std::string_view activePublicKey = sandboxPublicKey;
#endif

enum class Platform { macos, windows };
enum class Product { filther, granmaster, crammitMac, crammitWindows };
enum class Operation { activate, validate, deactivate };

std::string_view code(Product product);
std::string_view code(Platform platform);
std::string_view code(Operation operation);
bool compatible(Product product, Platform platform) noexcept;

struct Machine {
    Platform platform;
    std::string fingerprint; // 64 lowercase hex; never a raw serial number.
    std::string name;
};

// Native machine identity: reads the platform's UUID, validates it and
// returns a namespaced SHA-256 pseudonym. No raw UUID leaves the implementation.
// Missing/malformed firmware information returns nullopt, never a synthetic fallback.
// Disk/network adapters, hostname and friendly label do not affect the fingerprint.
std::optional<Machine> nativeMachine(std::string label = {});

// For the sandbox simulator only. Matches the v0.8.2 Python client exactly.
Machine testMachine(Platform platform, std::string label);
bool validMachine(const Machine& machine) noexcept;

class ReceiptVerifier;
class ReceiptStore;
#ifdef THS_PRODUCTION_LICENSING
class ProductionClient;
#else
class SandboxClient;
#endif

struct ReceiptInfo {
    std::int64_t licenseId = 0;
    std::int64_t activationId = 0;
    std::string activatedAt;  // UTC; informational, never used for expiry.
};

// Verifies against a pinned key, not one obtained via the network.
// Custom pins are for local unit testing; production must have separate protocol and keys.
class ReceiptVerifier final {
public:
#if defined(THS_PRODUCTION_LICENSING) && !defined(THS_LICENSING_TEST_PIN)
    ReceiptVerifier();
#else
    // Custom pins exist in sandbox and the isolated offline test target only.
    explicit ReceiptVerifier(std::string publicKeyHex = std::string(activePublicKey));
#endif
    std::optional<ReceiptInfo> verify(std::string_view receipt, Product product,
                                      const Machine& machine) const;
    const std::string& keyId() const noexcept { return keyId_; }

private:
    std::string publicKeyHex_;
    std::string keyId_;
};

enum class Status {
    active, released, notActivated,
    invalidInput, invalidLicense, slotsFull, platformMismatch,
    unavailable, rateLimited, unauthorized, unconfirmed, invalidResponse, cancelled
};
std::string_view code(Status status) noexcept;

// Optional worker controls. The cancel flag is owned by the caller, must
// outlive the call, and may be set by another thread. Cancellation is
// best-effort and never proves that a remote operation did not commit.
// Defaults preserve the standalone client's original behavior.
struct RequestOptions {
    const std::atomic_bool* cancel = nullptr;
    long connectTimeoutMs = 10000;
    long totalTimeoutMs = 90000;
};

struct Reply {
    Status status = Status::unconfirmed;
    long httpStatus = 0;
    int activeSlots = -1;
    int activationLimit = -1;
    std::string receipt; // populated only after cryptographic verification
};

// No credentials in the URL, logs, or files. Call from a background thread,
// never from a real-time callback. One explicitly requested operation per call.
#ifdef THS_PRODUCTION_LICENSING
class ProductionClient final {
public:
    ProductionClient() = default;
    Reply request(Operation operation, Product product, const Machine& machine,
                  std::string_view licenseKey,
                  const RequestOptions& options = {}) const;
};
#else
class SandboxClient final {
public:
    SandboxClient() = default;
    Reply request(Operation operation, Product product, const Machine& machine,
                  std::string_view licenseKey,
                  std::string_view basicUser = {},
                  std::string_view basicPassword = {},
                  const RequestOptions& options = {}) const;
};
#endif

// Receipt-only persistence. Reads are bounded and always verified by the caller.
// Path is chosen by the host, not derived from untrusted input.
class ReceiptStore final {
public:
    explicit ReceiptStore(std::filesystem::path directory);
    static std::filesystem::path defaultDirectory();
    std::filesystem::path path(Product product, const Machine& machine) const;
    std::optional<std::string> load(Product product, const Machine& machine) const;
    bool save(Product product, const Machine& machine, std::string_view receipt,
              const ReceiptVerifier& verifier) const;
    bool remove(Product product, const Machine& machine) const;
private:
    std::filesystem::path directory_;
};

struct Outcome {
    Reply reply;
    bool localStateUpdated = false; // activation/deactivation may succeed remotely before local I/O fails.
};

// Application-facing orchestration. No network in offlineStatus(). No permanent
// licence key storage. Each call is synchronous: schedule away from audio processing.
class LicensingSession final {
public:
    LicensingSession(Product product, Machine machine, ReceiptStore store);
    std::optional<ReceiptInfo> offlineStatus() const;
    Outcome perform(Operation op, std::string_view licenseKey,
#ifndef THS_PRODUCTION_LICENSING
                    std::string_view basicUser = {}, std::string_view basicPassword = {},
#endif
                    const RequestOptions& options = {}) const;
private:
    Product product_;
    Machine machine_;
    ReceiptStore store_;
    ReceiptVerifier verifier_;
#ifdef THS_PRODUCTION_LICENSING
    ProductionClient client_;
#else
    SandboxClient client_;
#endif
};

} // namespace treehouse::licensing
