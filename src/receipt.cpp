#include "internal.hpp"
#include <openssl/evp.h>
#include <algorithm>
#include <limits>
#include <memory>
#include <stdexcept>

namespace treehouse::licensing {
std::string_view code(Product p) {
    switch(p) {
        case Product::filther: return "filther";
        case Product::granmaster: return "granmaster";
        case Product::crammitMac: return "crammit-mac";
        case Product::crammitWindows: return "crammit-win";
    }
    throw std::invalid_argument("Unknown product");
}
std::string_view code(Platform p) {
    switch(p) {
        case Platform::macos: return "macos";
        case Platform::windows: return "windows";
    }
    throw std::invalid_argument("Unknown platform");
}
std::string_view code(Operation op) {
    switch(op) {
        case Operation::activate: return "activate";
        case Operation::validate: return "validate";
        case Operation::deactivate: return "deactivate";
    }
    throw std::invalid_argument("Unknown operation");
}
bool compatible(Product p, Platform f) noexcept {
    if (f != Platform::macos && f != Platform::windows) return false;
    switch(p) {
        case Product::filther: case Product::granmaster: return true;
        case Product::crammitMac: return f == Platform::macos;
#ifdef THS_PRODUCTION_LICENSING
        // The production Crammit Windows application is not enabled yet.
        case Product::crammitWindows: return false;
#else
        case Product::crammitWindows: return f == Platform::windows;
#endif
    }
    return false;
}
bool validMachine(const Machine& m) noexcept {
    return (m.platform == Platform::macos || m.platform == Platform::windows) &&
        detail::hex64(m.fingerprint) && m.name.size() <= 100 &&
        std::none_of(m.name.begin(), m.name.end(), [](unsigned char c){return c < 0x20 || c == 0x7f;});
}
Machine testMachine(Platform platform, std::string label) {
    const auto input = std::string("THS-CLI-TEST-v1|") + std::string(code(platform)) + "|" + label;
    Machine m{platform, detail::sha256(input), std::move(label)};
    if (!validMachine(m)) throw std::invalid_argument("Invalid test machine label");
    return m;
}
namespace detail {
bool hex64(std::string_view value) noexcept {
    return value.size()==64 && std::all_of(value.begin(), value.end(),
        [](char c){return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');});
}
std::string sha256(std::string_view value) {
    unsigned char bytes[EVP_MAX_MD_SIZE]; unsigned int len=0;
    if (EVP_Digest(value.data(), value.size(), bytes, &len, EVP_sha256(), nullptr)!=1 || len!=32)
        throw std::runtime_error("SHA-256 failed");
    std::string result;
    for (unsigned int i=0;i<len;++i) {
        constexpr char h[]="0123456789abcdef";
        result+=h[bytes[i]>>4]; result+=h[bytes[i]&15];
    }
    return result;
}
std::vector<unsigned char> decodeHex(std::string_view value) {
    if (!hex64(value)) throw std::invalid_argument("Expected 64 lowercase hex characters");
    const auto nibble=[](char c){return c<='9'?c-'0':c-'a'+10;};
    std::vector<unsigned char> out;
    for (std::size_t i=0;i<value.size();i+=2)
        out.push_back(static_cast<unsigned char>(16*nibble(value[i])+nibble(value[i+1])));
    return out;
}
std::string encode64(const unsigned char* data, std::size_t length) {
    if(length>16384) throw std::invalid_argument("Base64 input too long");
    std::string out(4*((length+2)/3)+1,'\0');
    int n=EVP_EncodeBlock(reinterpret_cast<unsigned char*>(out.data()), data, static_cast<int>(length));
    if(n<0) throw std::runtime_error("Base64 encoding failed");
    out.resize(static_cast<std::size_t>(n)); return out;
}
std::optional<std::vector<unsigned char>> decode64(std::string_view value) {
    if(value.empty()||value.size()>4096||value.size()%4) return std::nullopt;
    if(!std::all_of(value.begin(),value.end(),[](char c){
        return (c>='A'&&c<='Z')||(c>='a'&&c<='z')||(c>='0'&&c<='9')||c=='+'||c=='/'||c=='=';
    })) return std::nullopt;
    std::vector<unsigned char> bytes(3*(value.size()/4));
    int n=EVP_DecodeBlock(bytes.data(),reinterpret_cast<const unsigned char*>(value.data()),static_cast<int>(value.size()));
    if(n<0)return std::nullopt;
    if(value.back()=='=')--n;
    if(value[value.size()-2]=='=')--n;
    if(n<=0)return std::nullopt;
    bytes.resize(static_cast<std::size_t>(n));
    if(encode64(bytes.data(),bytes.size())!=value)return std::nullopt;
    return bytes;
}
std::optional<Json::Value> parseObject(std::string_view value,std::size_t limit) {
    if(value.empty()||value.size()>limit)return std::nullopt;
    Json::CharReaderBuilder b;
    Json::CharReaderBuilder::strictMode(&b.settings_);
    b["collectComments"]=false;
    b["rejectDupKeys"]=true;
    b["failIfExtra"]=true;
    b["stackLimit"]=16;
    b["skipBom"]=false;
    std::unique_ptr<Json::CharReader> reader(b.newCharReader());
    Json::Value r;
    if(!reader->parse(value.data(),value.data()+value.size(),&r,nullptr)||!r.isObject())return std::nullopt;
    return r;
}
bool stringEquals(const Json::Value& v,const char* field,std::string_view value) {
    return v[field].isString() && v[field].asString()==value;
}
bool timestamp(std::string_view s) noexcept {
    if(s.size()!=19||s[4]!='-'||s[7]!='-'||s[10]!=' '||s[13]!=':'||s[16]!=':')return false;
    for(std::size_t i=0;i<s.size();++i)
        if(i!=4&&i!=7&&i!=10&&i!=13&&i!=16&&(s[i]<'0'||s[i]>'9'))return false;
    auto parse=[&](int start,int n){int v=0;for(int i=0;i<n;++i)v=v*10+s[start+i]-'0';return v;};
    const int y=parse(0,4),m=parse(5,2),d=parse(8,2);
    if(y<1||m<1||m>12||d<1||parse(11,2)>23||parse(14,2)>59||parse(17,2)>59)return false;
    const int days[]={31,28,31,30,31,30,31,31,30,31,30,31};
    return d<=days[m-1]+(m==2&&y%4==0&&(y%100!=0||y%400==0));
}
}
#if defined(THS_PRODUCTION_LICENSING) && !defined(THS_LICENSING_TEST_PIN)
ReceiptVerifier::ReceiptVerifier():publicKeyHex_(productionPublicKey) {
#else
ReceiptVerifier::ReceiptVerifier(std::string pin):publicKeyHex_(std::move(pin)) {
#endif
    auto raw=detail::decodeHex(publicKeyHex_);
    keyId_=detail::sha256(std::string_view(reinterpret_cast<const char*>(raw.data()),raw.size()));
}
std::optional<ReceiptInfo> ReceiptVerifier::verify(std::string_view receipt,Product p,const Machine& m) const {
    try {
        if(!compatible(p,m.platform)||!validMachine(m)||receipt.size()>4096||
            receipt.substr(0,receiptDomain.size())!=receiptDomain)return std::nullopt;
        auto rest=receipt.substr(receiptDomain.size());
        auto dot=rest.find('.');
        if(dot==std::string_view::npos||rest.find('.',dot+1)!=std::string_view::npos)return std::nullopt;
        auto payload=detail::decode64(rest.substr(0,dot));
        auto sig=detail::decode64(rest.substr(dot+1));
        if(!payload||!sig||sig->size()!=64)return std::nullopt;
        auto raw=detail::decodeHex(publicKeyHex_);
        std::unique_ptr<EVP_PKEY,decltype(&EVP_PKEY_free)> key(
            EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519,nullptr,raw.data(),raw.size()),EVP_PKEY_free);
        std::unique_ptr<EVP_MD_CTX,decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(),EVP_MD_CTX_free);
        auto signedBytes=receipt.substr(0,receiptDomain.size()+dot);
        if(!key||!ctx||EVP_DigestVerifyInit(ctx.get(),nullptr,nullptr,nullptr,key.get())!=1||
           EVP_DigestVerify(ctx.get(),sig->data(),sig->size(),
              reinterpret_cast<const unsigned char*>(signedBytes.data()),signedBytes.size())!=1)return std::nullopt;
        // Only parse trusted signed claims after verifying the exact original bytes.
        auto parsed=detail::parseObject(std::string_view(reinterpret_cast<const char*>(payload->data()),payload->size()),4096);
        if(!parsed)return std::nullopt;
        const auto& obj=*parsed;
        const auto intPositive=[&](const char* f){
            auto t=obj[f].type();
            return (t==Json::intValue||t==Json::uintValue)&&obj[f].isInt64()&&obj[f].asInt64()>0;
        };
#ifdef THS_PRODUCTION_LICENSING
        if(obj.size()!=10||!detail::stringEquals(obj,"type","ths-production-activation-v1")||
           !detail::stringEquals(obj,"environment","production")||
#else
        if(!detail::stringEquals(obj,"type","ths-sandbox-activation-v1")||
           !detail::stringEquals(obj,"environment","sandbox")||
#endif
           !detail::stringEquals(obj,"key_id",keyId_)||
           !detail::stringEquals(obj,"product",code(p))||
           !detail::stringEquals(obj,"platform",code(m.platform))||
#ifdef THS_PRODUCTION_LICENSING
           !detail::stringEquals(obj,"machine_hash",detail::sha256("ths-production-machine-v1|"+m.fingerprint))||
#else
           !detail::stringEquals(obj,"machine_hash",detail::sha256("ths-sandbox-machine-v1|"+m.fingerprint))||
#endif
           !intPositive("license_id")||!intPositive("activation_id")||
           !obj["activated_at"].isString()||!detail::timestamp(obj["activated_at"].asString())||
           !obj.isMember("expires_at")||!obj["expires_at"].isNull())return std::nullopt;
#ifdef THS_PRODUCTION_LICENSING
        // Match PHP json_encode exactly (schema order, no whitespace, no
        // alternative escapes or numeric spellings). Every string below
        // has already been checked against a fixed ASCII value or format.
        const auto canonical = std::string("{\"type\":\"ths-production-activation-v1\",\"environment\":\"production\",\"key_id\":\"")
            + keyId_ + "\",\"license_id\":" + std::to_string(obj["license_id"].asInt64())
            + ",\"product\":\"" + std::string(code(p)) + "\",\"activation_id\":" + std::to_string(obj["activation_id"].asInt64())
            + ",\"machine_hash\":\"" + obj["machine_hash"].asString() + "\",\"platform\":\"" + std::string(code(m.platform))
            + "\",\"activated_at\":\"" + obj["activated_at"].asString() + "\",\"expires_at\":null}";
        if(canonical!=std::string_view(reinterpret_cast<const char*>(payload->data()),payload->size()))return std::nullopt;
#endif
        return ReceiptInfo{obj["license_id"].asInt64(),obj["activation_id"].asInt64(),obj["activated_at"].asString()};
    } catch(...) {return std::nullopt;}
}
}
