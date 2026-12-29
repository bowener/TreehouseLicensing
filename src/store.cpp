#include "internal.hpp"
#include <openssl/rand.h>
#include <system_error>
#include <stdexcept>
#include <cstdlib>
#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <shlobj.h>
#else
#include <cerrno>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace treehouse::licensing {
namespace fs=std::filesystem;
#ifdef THS_PRODUCTION_LICENSING
static constexpr auto receiptFolder = "production-v1";
#else
static constexpr auto receiptFolder = "sandbox-v1";
#endif
namespace {
bool privateDirectory(const fs::path& p,bool create) {
    std::error_code ec;
    bool created=false;
    if(create)created=fs::create_directories(p,ec);
    if(ec)return false;
    const auto st=fs::symlink_status(p,ec);
    if(ec||!fs::is_directory(st)||fs::is_symlink(st))return false;
#ifdef _WIN32
    (void)created;
    auto a=GetFileAttributesW(p.c_str());
    return a!=INVALID_FILE_ATTRIBUTES && !(a&FILE_ATTRIBUTE_REPARSE_POINT);
#else
    struct stat statbuf{};
    if(lstat(p.c_str(),&statbuf)!=0||statbuf.st_uid!=geteuid()||!S_ISDIR(statbuf.st_mode))return false;
    if(created&&chmod(p.c_str(),0700)!=0)return false;
    return created||((statbuf.st_mode&077)==0);
#endif
}
std::string tempSuffix() {
    unsigned char b[16];
    if(RAND_bytes(b,16)!=1)throw std::runtime_error("Unable to generate temporary filename");
    constexpr char h[]="0123456789abcdef";
    std::string o=".tmp-";
    for(auto c:b){o+=h[c>>4];o+=h[c&15];}
    return o;
}
#ifdef _WIN32
bool normalFile(HANDLE h) {
    BY_HANDLE_FILE_INFORMATION info{};
    return GetFileInformationByHandle(h,&info)&&
        !(info.dwFileAttributes&(FILE_ATTRIBUTE_DIRECTORY|FILE_ATTRIBUTE_REPARSE_POINT));
}
#endif
}
ReceiptStore::ReceiptStore(fs::path dir):directory_(std::move(dir)){
    if(directory_.empty()||!directory_.is_absolute())throw std::invalid_argument("Receipt directory must be absolute");
}
fs::path ReceiptStore::defaultDirectory() {
#ifdef _WIN32
    PWSTR data=nullptr;
    if(FAILED(SHGetKnownFolderPath(FOLDERID_LocalAppData,0,nullptr,&data))||!data)
        throw std::runtime_error("Cannot locate user application data");
    fs::path path(data);CoTaskMemFree(data);
    return path/"Treehouse Studios"/"Licensing"/receiptFolder;
#else
    const char* home=std::getenv("HOME");
    if(!home||!*home||!fs::path(home).is_absolute())throw std::runtime_error("Cannot locate home directory");
#ifdef __APPLE__
    return fs::path(home)/"Library"/"Application Support"/"Treehouse Studios"/"Licensing"/receiptFolder;
#else
    return fs::path(home)/".local"/"share"/"Treehouse Studios"/"Licensing"/receiptFolder;
#endif
#endif
}
fs::path ReceiptStore::path(Product p,const Machine& m) const {
    if(!compatible(p,m.platform)||!validMachine(m))throw std::invalid_argument("Invalid product or machine");
    return directory_/(std::string(code(p))+"-"+std::string(code(m.platform))+"-"+m.fingerprint+".receipt");
}
std::optional<std::string> ReceiptStore::load(Product p,const Machine& m) const {
    try {
        auto f=path(p,m);
        if(!privateDirectory(directory_,false))return std::nullopt;
#ifdef _WIN32
        HANDLE h=CreateFileW(f.c_str(),GENERIC_READ,FILE_SHARE_READ,nullptr,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT,nullptr);
        if(h==INVALID_HANDLE_VALUE)return std::nullopt;
        LARGE_INTEGER size{};
        char bytes[4097];DWORD n=0;
        bool ok=normalFile(h)&&GetFileSizeEx(h,&size)&&size.QuadPart>0&&size.QuadPart<=4096&&
            ReadFile(h,bytes,sizeof(bytes),&n,nullptr)&&n==size.QuadPart;
        CloseHandle(h);
        if(!ok)return std::nullopt;
        return std::string(bytes,n);
#else
        int fd=open(f.c_str(),O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK);
        if(fd<0)return std::nullopt;
        struct stat st{};
        char bytes[4097];
        bool ok=fstat(fd,&st)==0&&S_ISREG(st.st_mode)&&st.st_uid==geteuid()&&
            (st.st_mode&077)==0&&st.st_size>0&&st.st_size<=4096;
        std::size_t total=0;
        while(ok&&total<sizeof(bytes)){
            auto n=read(fd,bytes+total,sizeof(bytes)-total);
            if(n<0&&errno==EINTR)continue;
            if(n<0){ok=false;break;}
            if(!n)break;
            total+=static_cast<std::size_t>(n);
        }
        close(fd);
        if(!ok||total!=static_cast<std::size_t>(st.st_size)||total>4096)return std::nullopt;
        return std::string(bytes,total);
#endif
    }catch(...){return std::nullopt;}
}
bool ReceiptStore::save(Product p,const Machine& m,std::string_view receipt,const ReceiptVerifier& verifier) const {
    try {
        if(!verifier.verify(receipt,p,m)||!privateDirectory(directory_,true))return false;
        auto f=path(p,m);
#ifdef _WIN32
        // Same-directory atomic write, but avoid appending a random suffix to
        // the already long product/platform/fingerprint receipt filename.
        // A short unique sibling name leaves headroom under MAX_PATH.
        auto temp=directory_/tempSuffix();
#else
        auto temp=f;
        temp+=tempSuffix();
#endif
#ifdef _WIN32
        HANDLE h=CreateFileW(temp.c_str(),GENERIC_WRITE,0,nullptr,CREATE_NEW,FILE_ATTRIBUTE_NORMAL,nullptr);
        if(h==INVALID_HANDLE_VALUE)return false;
        DWORD n=0;
        bool ok=WriteFile(h,receipt.data(),static_cast<DWORD>(receipt.size()),&n,nullptr)&&
            n==receipt.size()&&FlushFileBuffers(h);
        if(!CloseHandle(h))ok=false;
        if(ok)ok=MoveFileExW(temp.c_str(),f.c_str(),MOVEFILE_REPLACE_EXISTING|MOVEFILE_WRITE_THROUGH)!=0;
        if(!ok)DeleteFileW(temp.c_str());
#else
        int fd=open(temp.c_str(),O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0600);
        if(fd<0)return false;
        std::size_t written=0;bool ok=true;
        while(written<receipt.size()){
            auto n=write(fd,receipt.data()+written,receipt.size()-written);
            if(n<0&&errno==EINTR)continue;
            if(n<=0){ok=false;break;}
            written+=static_cast<std::size_t>(n);
        }
        if(ok)ok=fsync(fd)==0;
        if(close(fd)!=0)ok=false;
        if(ok)ok=rename(temp.c_str(),f.c_str())==0;
        if(!ok)unlink(temp.c_str());
#endif
        return ok;
    }catch(...){return false;}
}
bool ReceiptStore::remove(Product p,const Machine& m) const {
    try {
        auto f=path(p,m);
        std::error_code ec;
        if(!fs::exists(directory_,ec))return !ec;
        if(!privateDirectory(directory_,false))return false;
#ifdef _WIN32
        if(DeleteFileW(f.c_str()))return true;
        return GetLastError()==ERROR_FILE_NOT_FOUND;
#else
        if(unlink(f.c_str())==0)return true;
        return errno==ENOENT;
#endif
    }catch(...){return false;}
}
LicensingSession::LicensingSession(Product p,Machine m,ReceiptStore store)
    :product_(p),machine_(std::move(m)),store_(std::move(store)) {
    if(!compatible(p,machine_.platform)||!validMachine(machine_))throw std::invalid_argument("Invalid machine or product");
}
std::optional<ReceiptInfo> LicensingSession::offlineStatus() const {
    auto raw=store_.load(product_,machine_);
    return raw?verifier_.verify(*raw,product_,machine_):std::nullopt;
}
Outcome LicensingSession::perform(Operation op,std::string_view license,
#ifndef THS_PRODUCTION_LICENSING
                                  std::string_view user,std::string_view password,
#endif
                                  const RequestOptions& options) const {
    Outcome result;
#ifdef THS_PRODUCTION_LICENSING
    result.reply=client_.request(op,product_,machine_,license,options);
#else
    result.reply=client_.request(op,product_,machine_,license,user,password,options);
#endif
    if(op==Operation::activate&&result.reply.status==Status::active) {
        result.localStateUpdated=store_.save(product_,machine_,result.reply.receipt,verifier_);
    } else if(op==Operation::deactivate&&(result.reply.status==Status::released||result.reply.status==Status::notActivated)) {
        result.localStateUpdated=store_.remove(product_,machine_);
    }
    // validate is intentionally read-only. Network failure never invalidates a perpetual receipt.
    return result;
}
}
