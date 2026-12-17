#include "internal.hpp"
#include <algorithm>
#include <openssl/crypto.h>
#ifdef __APPLE__
#include <CoreFoundation/CoreFoundation.h>
#include <IOKit/IOKitLib.h>
#elif defined(_WIN32)
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#endif

namespace treehouse::licensing {
namespace detail {

std::optional<std::string> canonicalUuid(std::string_view value) {
    if(value.size()!=36)return std::nullopt;
    std::string out;
    out.reserve(36);
    bool anyNonZero=false,anyNonF=false;
    for(std::size_t i=0;i<value.size();++i) {
        char c=value[i];
        if(i==8||i==13||i==18||i==23) {
            if(c!='-')return std::nullopt;
        } else {
            if(c>='A'&&c<='F')c=static_cast<char>(c-'A'+'a');
            if(!((c>='a'&&c<='f')||(c>='0'&&c<='9')))return std::nullopt;
            anyNonZero|=c!='0';
            anyNonF|=c!='f';
        }
        out+=c;
    }
    if(!anyNonZero||!anyNonF)return std::nullopt;
    return out;
}

std::optional<std::string> nativeFingerprint(Platform platform,std::string_view uuid) {
    if(platform!=Platform::macos&&platform!=Platform::windows)return std::nullopt;
    auto canonical=canonicalUuid(uuid);
    if(!canonical)return std::nullopt;
    // Preserve this exact versioned domain and canonicalization. Changing them
    // would cause a different identity, invalidating previous local receipts.
    auto input=std::string("ths-native-machine-v1|")+std::string(code(platform))+"|"+*canonical;
    auto fingerprint=sha256(input);
    OPENSSL_cleanse(input.data(),input.size());
    OPENSSL_cleanse(canonical->data(),canonical->size());
    return fingerprint;
}

std::optional<std::string> smbiosSystemUuid(const std::vector<unsigned char>& raw) {
    constexpr std::size_t MaxTable=4*1024*1024;
    constexpr std::size_t Header=8;
    if(raw.size()<Header||raw.size()>MaxTable+Header)return std::nullopt;
    // SMBIOS >= 2.6 defines canonical mixed-endian UUID representation.
    // Reject older layouts rather than guess the machine identifier.
    const unsigned major=raw[1],minor=raw[2];
    if(major<2||(major==2&&minor<6))return std::nullopt;
    std::size_t length=static_cast<std::size_t>(raw[4])|
        (static_cast<std::size_t>(raw[5])<<8)|
        (static_cast<std::size_t>(raw[6])<<16)|
        (static_cast<std::size_t>(raw[7])<<24);
    if(length!=raw.size()-Header||length<6||length>MaxTable)return std::nullopt;
    const std::size_t end=Header+length;
    std::optional<std::string> uuid;
    bool seenSystem=false,seenEnd=false;
    for(std::size_t pos=Header;pos<end;) {
        if(end-pos<4)return std::nullopt;
        const unsigned type=raw[pos],formatted=raw[pos+1];
        if(formatted<4||formatted>end-pos)return std::nullopt;
        std::size_t strings=pos+formatted;
        // Every structure's string area terminates with two consecutive NULs.
        while(strings+1<end&&(raw[strings]!=0||raw[strings+1]!=0))++strings;
        if(strings+1>=end)return std::nullopt;

        if(type==1) {
            // System Information structure; UUID field starts at offset 8.
            if(seenSystem||formatted<24)return std::nullopt;
            seenSystem=true;
            auto at=pos+8;
            // First 3 UUID fields in the firmware table are little-endian.
            constexpr unsigned order[]={3,2,1,0,5,4,7,6,8,9,10,11,12,13,14,15};
            constexpr char hex[]="0123456789abcdef";
            std::string text;
            for(unsigned i=0;i<16;++i) {
                if(i==4||i==6||i==8||i==10)text+='-';
                const auto b=raw[at+order[i]];
                text+=hex[b>>4];text+=hex[b&15];
            }
            uuid=canonicalUuid(text);
            OPENSSL_cleanse(text.data(),text.size());
            if(!uuid)return std::nullopt;
        }
        pos=strings+2;
        if(type==127) {
            // Type 127 is the end-of-table marker. Accept only zero padding.
            if(formatted!=4||
                !std::all_of(raw.begin()+static_cast<std::ptrdiff_t>(pos),raw.end(),
                    [](unsigned char c){return c==0;}))return std::nullopt;
            seenEnd=true;
            break;
        }
    }
    if(!seenEnd||!seenSystem)return std::nullopt;
    return uuid;
}
} // detail

std::optional<Machine> nativeMachine(std::string label) {
    try {
#if defined(__APPLE__)
        constexpr auto platform=Platform::macos;
        // MAC hardware UUID via IOKit. No ioreg subprocess or hostname.
        io_service_t service=IOServiceGetMatchingService(
            kIOMainPortDefault,IOServiceMatching("IOPlatformExpertDevice"));
        if(service==IO_OBJECT_NULL)return std::nullopt;
        CFTypeRef value=IORegistryEntryCreateCFProperty(service,CFSTR("IOPlatformUUID"),kCFAllocatorDefault,0);
        IOObjectRelease(service);
        if(!value)return std::nullopt;
        char buffer[37]{};
        bool ok=CFGetTypeID(value)==CFStringGetTypeID()&&
            CFStringGetLength(static_cast<CFStringRef>(value))==36&&
            CFStringGetCString(static_cast<CFStringRef>(value),buffer,sizeof(buffer),kCFStringEncodingASCII);
        CFRelease(value);
        if(!ok){OPENSSL_cleanse(buffer,sizeof(buffer));return std::nullopt;}
        auto fingerprint=detail::nativeFingerprint(platform,std::string_view(buffer,36));
        OPENSSL_cleanse(buffer,sizeof(buffer));
        if(!fingerprint)return std::nullopt;
        if(label.empty())label="This Mac";
#elif defined(_WIN32)
        constexpr auto platform=Platform::windows;
        constexpr DWORD provider=(DWORD('R')<<24)|(DWORD('S')<<16)|(DWORD('M')<<8)|DWORD('B');
        const UINT size=GetSystemFirmwareTable(provider,0,nullptr,0);
        if(size<8||size>4*1024*1024+8)return std::nullopt;
        std::vector<unsigned char> bytes(size);
        const UINT readSize=GetSystemFirmwareTable(provider,0,bytes.data(),size);
        if(readSize!=size){
            OPENSSL_cleanse(bytes.data(),bytes.size());
            return std::nullopt;
        }
        auto uuid=detail::smbiosSystemUuid(bytes);
        OPENSSL_cleanse(bytes.data(),bytes.size());
        if(!uuid)return std::nullopt;
        auto fingerprint=detail::nativeFingerprint(platform,*uuid);
        OPENSSL_cleanse(uuid->data(),uuid->size());
        if(!fingerprint)return std::nullopt;
        if(label.empty())label="This Windows PC";
#else
        // Linux development can exercise the pure parser and hash tests,
        // but is not a supported native product target.
        (void)label;
        return std::nullopt;
#endif
#if defined(__APPLE__) || defined(_WIN32)
        Machine machine{platform,std::move(*fingerprint),std::move(label)};
        return validMachine(machine)?std::optional<Machine>(std::move(machine)):std::nullopt;
#endif
    }catch(...){return std::nullopt;}
}
} // namespace treehouse::licensing
