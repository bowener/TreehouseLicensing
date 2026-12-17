#pragma once
#include "treehouse/licensing.hpp"
#include <json/json.h>
#include <array>
#include <optional>
#include <vector>

namespace treehouse::licensing::detail {
bool hex64(std::string_view value) noexcept;
std::string sha256(std::string_view value);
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
