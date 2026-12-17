#pragma once
#include "treehouse/licensing.hpp"
#include <json/json.h>
#include <json/version.h>
#if JSONCPP_VERSION_HEXA < 0x01090000
#error JsonCpp 1.9 or newer is required
#endif
#include <array>
#include <optional>
#include <vector>

namespace treehouse::licensing::detail {
bool hex64(std::string_view value) noexcept;
std::string sha256(std::string_view value);
std::optional<std::string> canonicalUuid(std::string_view value);
std::optional<std::string> nativeFingerprint(Platform platform, std::string_view uuid);
// Windows RawSMBIOSData parser independent of Win32, testable on every platform.
std::optional<std::string> smbiosSystemUuid(const std::vector<unsigned char>& raw);
std::vector<unsigned char> decodeHex(std::string_view value);
std::string encode64(const unsigned char* data, std::size_t length);
std::optional<std::vector<unsigned char>> decode64(std::string_view value);
std::optional<Json::Value> parseObject(std::string_view value, std::size_t limit);
bool stringEquals(const Json::Value& object, const char* field, std::string_view value);
bool timestamp(std::string_view date) noexcept;
Reply parseReply(long http, std::string_view body, Operation op, Product product,
                 const Machine& machine, const ReceiptVerifier& verifier);
std::optional<std::string> makeBody(Operation op, Product product, const Machine& machine,
                  std::string_view licenseKey);
}
