#include "internal.hpp"
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <algorithm>
#include <iterator>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <vector>
#ifndef _WIN32
#include <sys/stat.h>
#endif

using namespace treehouse::licensing;
namespace fs=std::filesystem;
namespace {
void check(bool pass,const char* msg) {if(!pass)throw std::runtime_error(msg);}
struct Fixture {
    // Random ephemeral test key. Never the development or production signing key.
    std::unique_ptr<EVP_PKEY,decltype(&EVP_PKEY_free)> privateKey{nullptr,EVP_PKEY_free};
    std::string publicHex;
    Machine machine=testMachine(Platform::macos,"Unit Test Mac");
    Json::Value payload;
    Fixture(){
        unsigned char seed[32],pub[32];std::size_t len=sizeof(pub);
        check(RAND_bytes(seed,sizeof(seed))==1,"Random key generation");
        privateKey.reset(EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519,nullptr,seed,sizeof(seed)));
        check(privateKey&&EVP_PKEY_get_raw_public_key(privateKey.get(),pub,&len)==1&&len==32,"Public key");
        constexpr char h[]="0123456789abcdef";
        for(auto b:pub){publicHex+=h[b>>4];publicHex+=h[b&15];}
        payload["type"]="ths-sandbox-activation-v1";payload["environment"]="sandbox";
        payload["key_id"]=ReceiptVerifier(publicHex).keyId();
        payload["license_id"]=5;payload["activation_id"]=6;
        payload["product"]="filther";payload["platform"]="macos";
        payload["machine_hash"]=detail::sha256("ths-sandbox-machine-v1|"+machine.fingerprint);
        payload["activated_at"]="2026-12-17 03:41:47";payload["expires_at"]=Json::Value();
    }
    ReceiptVerifier verifier(){return ReceiptVerifier(publicHex);}
    std::string signRaw(std::string data) {
        auto encoded=detail::encode64(reinterpret_cast<const unsigned char*>(data.data()),data.size());
        std::string bytes=std::string(receiptDomain)+encoded;
        unsigned char sig[64];std::size_t n=sizeof(sig);
        std::unique_ptr<EVP_MD_CTX,decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(),EVP_MD_CTX_free);
        check(ctx&&EVP_DigestSignInit(ctx.get(),nullptr,nullptr,nullptr,privateKey.get())==1&&
            EVP_DigestSign(ctx.get(),sig,&n,reinterpret_cast<const unsigned char*>(bytes.data()),bytes.size())==1&&n==64,"Sign");
        return bytes+"."+detail::encode64(sig,n);
    }
    std::string receipt(){Json::StreamWriterBuilder b;b["indentation"]="";return signRaw(Json::writeString(b,payload));}
    Json::Value response(Operation op) {
        Json::Value o;
        o["sandbox"]=true;o["operation"]=std::string(code(op));o["product"]="filther";o["status"]="active";
        o["active_slots"]=3;o["activation_limit"]=3;
        if(op==Operation::activate)o["offline_receipt"]=receipt();
        if(op==Operation::deactivate){o["status"]="released";o["active_slots"]=2;}
        return o;
    }
    Reply parse(Operation op,const Json::Value& value,long http=200) {
        Json::StreamWriterBuilder b;b["indentation"]="";
        return detail::parseReply(http,Json::writeString(b,value),op,Product::filther,machine,verifier());
    }
};
// A little-endian SMBIOS 2.6+ fictional System Information structure.
// No real hardware identifier is in the source or fixtures.
std::vector<unsigned char> firmware(bool secondSystem=false) {
    std::vector<unsigned char> table={0,4,0,0,0,0}; // type 0, empty strings
    const std::vector<unsigned char> system={
        1,24,1,0,0,0,0,0, // type, length, handle, four string indexes
        0x33,0x22,0x11,0x00,0x55,0x44,0x77,0x66,
        0x88,0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff,
        0,0 // end of string area
    };
    table.insert(table.end(),system.begin(),system.end());
    if(secondSystem)table.insert(table.end(),system.begin(),system.end());
    const unsigned char end[]={127,4,0xff,0xff,0,0};
    table.insert(table.end(),std::begin(end),std::end(end));
    const auto size=table.size();
    std::vector<unsigned char> raw={0,3,5,0,
        static_cast<unsigned char>(size),static_cast<unsigned char>(size>>8),
        static_cast<unsigned char>(size>>16),static_cast<unsigned char>(size>>24)};
    raw.insert(raw.end(),table.begin(),table.end());
    return raw;
}
struct Temp {
    fs::path path;
    Temp(){
        unsigned char r[16];check(RAND_bytes(r,16)==1,"Random temp path");
        auto suffix=detail::sha256(std::string_view(reinterpret_cast<char*>(r),16));
        path=fs::temp_directory_path()/("ths-tests-"+suffix);
        check(fs::create_directory(path),"New temp directory");
    }
    ~Temp(){std::error_code ec;fs::remove_all(path,ec);}
};
}
int main(){
    using Test=std::pair<const char*,std::function<void()>>;
    std::vector<Test> tests={
        {"Pinned sandbox key matches server key ID",[]{
            check(ReceiptVerifier().keyId()=="81d30fc1204cb2289c6eeea3940e6e9907a372242446745e65f7fdda45b5df2e","Pinned key mismatch");
        }},
        {"Fingerprint matches v0.8.2 Python simulator",[]{
            auto m=testMachine(Platform::macos,"Desktop API Mac");
            check(detail::sha256("ths-sandbox-machine-v1|"+m.fingerprint)=="830f5ceeae80915d0e2f183a2f3eb7ddf2cd61be54fd3b67f3f13b2551e3b6fa","Fingerprint mismatch");
        }},
        {"Native UUID canonicalizes uppercase and lowercase identically",[]{
            const auto a=detail::canonicalUuid("00112233-4455-6677-8899-AABBCCDDEEFF");
            const auto b=detail::canonicalUuid("00112233-4455-6677-8899-aabbccddeeff");
            check(a&&a==b&&*a=="00112233-4455-6677-8899-aabbccddeeff","Normalization mismatch");
        }},
        {"Malformed, zero and unavailable UUIDs rejected",[]{
            for(auto x:{"","00000000-0000-0000-0000-000000000000","FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF",
                        "00112233-4455-6677-8899-aabbccddeefg","00112233445566778899aabbccddeeff",
                        " 00112233-4455-6677-8899-aabbccddeeff"})
                check(!detail::canonicalUuid(x),"Invalid UUID accepted");
        }},
        {"Native fingerprint format and platform domain match fixed vectors",[]{
            const std::string uuid="00112233-4455-6677-8899-AABBCCDDEEFF";
            const auto m=detail::nativeFingerprint(Platform::macos,uuid);
            const auto w=detail::nativeFingerprint(Platform::windows,uuid);
            check(m&&*m=="e461d805427c21c6d69950d4010704667f2e5e7eb4176c208802879860836231","Mac vector");
            check(w&&*w=="fe23c66f1327b325de1d282ab178a27cc178f42895f9f6bfd04d31137cec40d1","Windows vector");
            check(*m!=*w&&*m!=testMachine(Platform::macos,uuid).fingerprint,"Identity namespace collision");
        }},
        {"Hardware UUID change changes the native fingerprint",[]{
            auto m=detail::nativeFingerprint(Platform::macos,"00112233-4455-6677-8899-aabbccddeeff");
            auto n=detail::nativeFingerprint(Platform::macos,"00112233-4455-6677-8899-aabbccddeefe");
            check(m&&n&&m!=n,"Hardware change not recognized");
        }},
        {"SMBIOS UUID byte order matches documented canonical UUID",[]{
            auto u=detail::smbiosSystemUuid(firmware());
            check(u&&*u=="00112233-4455-6677-8899-aabbccddeeff","Wrong SMBIOS byte order");
            check(detail::nativeFingerprint(Platform::windows,*u)==detail::nativeFingerprint(
                Platform::windows,"00112233-4455-6677-8899-AABBCCDDEEFF"),"Windows fingerprint mismatch");
        }},
        {"SMBIOS parser rejects every truncation and bad declared size",[]{
            const auto full=firmware();
            for(std::size_t i=0;i<full.size();++i) {
                std::vector<unsigned char> shortData(full.begin(),full.begin()+static_cast<std::ptrdiff_t>(i));
                check(!detail::smbiosSystemUuid(shortData),"Truncated firmware accepted");
            }
            auto raw=full;raw[4]++;check(!detail::smbiosSystemUuid(raw),"Declared size mismatch");
            raw=full;raw[4]--;check(!detail::smbiosSystemUuid(raw),"Declared size too small");
        }},
        {"SMBIOS parser rejects duplicate system, pre-2.6 and bad UUIDs",[]{
            check(!detail::smbiosSystemUuid(firmware(true)),"Duplicate system record");
            auto raw=firmware();raw[1]=2;raw[2]=5;
            check(!detail::smbiosSystemUuid(raw),"Ambiguous old SMBIOS accepted");
            for(auto bad:{0,255}) {
                raw=firmware();std::fill(raw.begin()+22,raw.begin()+38,static_cast<unsigned char>(bad));
                check(!detail::smbiosSystemUuid(raw),"Unavailable UUID accepted");
            }
        }},
        {"SMBIOS parser rejects malformed structure lengths and terminators",[]{
            auto raw=firmware();raw[15]=23;check(!detail::smbiosSystemUuid(raw),"Short system structure");
            raw=firmware();raw[15]=255;check(!detail::smbiosSystemUuid(raw),"Out-of-bounds structure");
            raw=firmware();raw[15]=0;check(!detail::smbiosSystemUuid(raw),"Zero structure length");
            raw=firmware();raw.back()=1;check(!detail::smbiosSystemUuid(raw),"Broken terminator");
            raw=firmware();raw[40]=126;check(!detail::smbiosSystemUuid(raw),"Missing end marker");
        }},
        {"Signed receipt stays bound to hardware fingerprint after label change",[]{
            Fixture f;
            auto a=detail::nativeFingerprint(Platform::macos,"00112233-4455-6677-8899-aabbccddeeff");
            auto b=detail::nativeFingerprint(Platform::macos,"00112233-4455-6677-8899-aabbccddeefe");
            check(a&&b,"Native fingerprint");
            f.machine.fingerprint=*a;
            f.payload["machine_hash"]=detail::sha256("ths-sandbox-machine-v1|"+*a);
            auto r=f.receipt();f.machine.name="Renamed machine";
            check(f.verifier().verify(r,Product::filther,f.machine).has_value(),"Label changed entitlement");
            f.machine.fingerprint=*b;
            check(!f.verifier().verify(r,Product::filther,f.machine),"Different machine authorized");
        }},
        {"Native identity is stable on supported host; otherwise no silent fallback",[]{
#if defined(__APPLE__) || defined(_WIN32)
            auto first=nativeMachine("First label"),second=nativeMachine("Second label");
            check(first&&second&&validMachine(*first)&&validMachine(*second),"Native machine identifier unavailable");
            check(first->fingerprint==second->fingerprint&&first->platform==second->platform,"Unstable machine identity");
            check(first->name=="First label"&&second->name=="Second label","Label changed");
            check(first->fingerprint!=testMachine(first->platform,"First label").fingerprint,"Synthetic identity returned");
#else
            check(!nativeMachine("Test"),"Unsupported OS returned native identity");
#endif
        }},
        {"Known SHA-256 vector",[]{check(detail::sha256("abc")=="ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad","SHA mismatch");}},
        {"Signed no-expiry receipt verifies",[]{Fixture f;auto x=f.verifier().verify(f.receipt(),Product::filther,f.machine);check(x&&x->licenseId==5&&x->activationId==6,"Invalid receipt");}},
        {"Receipt from unrelated key fails",[]{Fixture a,b;check(!a.verifier().verify(b.receipt(),Product::filther,b.machine),"Wrong pin accepted");}},
        {"Payload tamper fails",[]{Fixture f;auto r=f.receipt();auto i=receiptDomain.size()+3;r[i]=r[i]=='A'?'B':'A';check(!f.verifier().verify(r,Product::filther,f.machine),"Tamper accepted");}},
        {"Signature tamper fails",[]{Fixture f;auto r=f.receipt();auto i=r.rfind('.')+2;r[i]=r[i]=='A'?'B':'A';check(!f.verifier().verify(r,Product::filther,f.machine),"Signature tamper accepted");}},
        {"Wrong product and platform fail",[]{Fixture f;auto r=f.receipt();check(!f.verifier().verify(r,Product::granmaster,f.machine),"Wrong product");f.machine.platform=Platform::windows;check(!f.verifier().verify(r,Product::filther,f.machine),"Wrong platform");}},
        {"Wrong fingerprint fails",[]{Fixture f;auto r=f.receipt();f.machine.fingerprint=std::string(64,'a');check(!f.verifier().verify(r,Product::filther,f.machine),"Wrong fingerprint");}},
        {"Production claims rejected even when signed",[]{Fixture f;f.payload["environment"]="production";check(!f.verifier().verify(f.receipt(),Product::filther,f.machine),"Production accepted");}},
        {"Wrong signed key identifier rejected",[]{Fixture f;f.payload["key_id"]=std::string(64,'0');check(!f.verifier().verify(f.receipt(),Product::filther,f.machine),"Wrong key ID");}},
        {"Missing or non-null expiry rejected",[]{Fixture f;f.payload.removeMember("expires_at");check(!f.verifier().verify(f.receipt(),Product::filther,f.machine),"Missing expiry");f.payload["expires_at"]="2099-01-01";check(!f.verifier().verify(f.receipt(),Product::filther,f.machine),"Expiry accepted");}},
        {"Malformed timestamp and fractional IDs rejected",[]{Fixture f;f.payload["activated_at"]="2026-02-29 03:41:47";check(!f.verifier().verify(f.receipt(),Product::filther,f.machine),"Invalid date");f.payload["activated_at"]="2024-02-29 03:41:47";f.payload["activation_id"]=1.0;check(!f.verifier().verify(f.receipt(),Product::filther,f.machine),"Floating point ID");}},
        {"Malformed base64 and oversized receipts rejected",[]{Fixture f;auto r=f.receipt();check(!f.verifier().verify(r+"A",Product::filther,f.machine),"Extra data");check(!f.verifier().verify(std::string(4097,'A'),Product::filther,f.machine),"Too long");check(!f.verifier().verify(r+"."+r,Product::filther,f.machine),"More separators");}},
        {"Signed duplicate JSON claims rejected",[]{Fixture f;Json::StreamWriterBuilder b;b["indentation"]="";auto data=Json::writeString(b,f.payload);data.pop_back();data+=",\"product\":\"filther\"}";check(!f.verifier().verify(f.signRaw(data),Product::filther,f.machine),"Duplicate keys");}},
        {"Activation response requires verified receipt",[]{Fixture f;auto o=f.response(Operation::activate);auto r=f.parse(Operation::activate,o);check(r.status==Status::active&&r.activeSlots==3&&!r.receipt.empty(),"Valid server result");o["offline_receipt"]="bad";check(f.parse(Operation::activate,o).status==Status::invalidResponse,"Bad receipt accepted");}},
        {"Response operation, product, sandbox and count checked",[]{Fixture f;auto o=f.response(Operation::activate);o["active_slots"]=4;check(f.parse(Operation::activate,o).status==Status::invalidResponse,"Wrong count");o=f.response(Operation::activate);o["sandbox"]=false;check(f.parse(Operation::activate,o).status==Status::invalidResponse,"Non-sandbox");o=f.response(Operation::activate);o["operation"]="validate";check(f.parse(Operation::activate,o).status==Status::invalidResponse,"Wrong operation");o=f.response(Operation::activate);o["product"]="granmaster";check(f.parse(Operation::activate,o).status==Status::invalidResponse,"Wrong product");}},
        {"Read-only validation and confirmed deactivation",[]{Fixture f;auto v=f.parse(Operation::validate,f.response(Operation::validate));auto d=f.parse(Operation::deactivate,f.response(Operation::deactivate));check(v.status==Status::active&&v.receipt.empty()&&d.status==Status::released&&d.activeSlots==2,"Operation result");}},
        {"Unexpected receipt on read-only response rejected",[]{Fixture f;auto o=f.response(Operation::validate);o["offline_receipt"]=f.receipt();check(f.parse(Operation::validate,o).status==Status::invalidResponse,"Unexpected receipt");}},
        {"Errors never return usable receipt",[]{Fixture f;auto o=f.response(Operation::activate);check(f.parse(Operation::activate,o,503).status==Status::unconfirmed,"Unconfirmed");check(f.parse(Operation::activate,o,429).status==Status::rateLimited,"Rate limit");o["status"]="slots_full";auto a=f.parse(Operation::activate,o,409);check(a.status==Status::slotsFull&&a.receipt.empty(),"Slots full");}},
        {"Input validation and scoped JSON request",[]{Fixture f;auto key="THS-SBX-"+std::string(64,'a');auto body=detail::makeBody(Operation::activate,Product::filther,f.machine,key);check(body.has_value(),"Request");auto obj=detail::parseObject(*body,4096);check(obj&&obj->size()==5&&(*obj)["machine_name"].isString(),"Activate shape");body=detail::makeBody(Operation::validate,Product::filther,f.machine,key);obj=detail::parseObject(*body,4096);check(obj&&obj->size()==4&&!obj->isMember("machine_name"),"Validate shape");check(!detail::makeBody(Operation::activate,Product::crammitWindows,f.machine,key),"Platform mismatch");check(!detail::makeBody(Operation::activate,Product::filther,f.machine,"bad"),"Bad key");}},
        {"Pre-cancelled operations never touch local receipt",[]{
            Fixture f;Temp t;ReceiptStore s(t.path/"receipts");auto receipt=f.receipt();
            check(s.save(Product::filther,f.machine,receipt,f.verifier()),"Save fixture");
            std::atomic_bool cancel{true};
            LicensingSession session(Product::filther,f.machine,s);
            auto key="THS-SBX-"+std::string(64,'a');
            for(auto op:{Operation::activate,Operation::validate,Operation::deactivate}) {
                auto result=session.perform(op,key,"","",RequestOptions{&cancel,5000,15000});
                check(result.reply.status==Status::cancelled&&result.reply.httpStatus==0&&
                    result.reply.receipt.empty()&&!result.localStateUpdated,"Cancellation must be unconfirmed");
                check(s.load(Product::filther,f.machine)==receipt,"Cancelled operation changed receipt");
            }
        }},
        {"Invalid timeout options never start a request",[]{
            auto m=testMachine(Platform::macos,"Timeout test");
            auto key="THS-SBX-"+std::string(64,'a');
            for(auto options:{RequestOptions{nullptr,0,15000},RequestOptions{nullptr,-1,1000},
                 RequestOptions{nullptr,10001,15000},RequestOptions{nullptr,5000,90001},
                 RequestOptions{nullptr,5000,4000},RequestOptions{nullptr,1,0}}) {
                auto r=SandboxClient().request(Operation::activate,Product::filther,m,key,"","",options);
                check(r.status==Status::invalidInput&&r.httpStatus==0&&r.receipt.empty(),"Invalid timeout accepted");
            }
        }},
        {"Server cannot report client-only cancellation",[]{
            Fixture f;auto o=f.response(Operation::activate);o["status"]="cancelled";
            check(f.parse(Operation::activate,o).status==Status::invalidResponse,"Accepted server cancellation");
            check(code(Status::cancelled)=="cancelled","Missing cancellation status");
        }},
        {"Local receipt persists across store instances",[]{Fixture f;Temp t;ReceiptStore s(t.path/"receipts");auto receipt=f.receipt();check(!s.load(Product::filther,f.machine),"Unexpected receipt");check(s.save(Product::filther,f.machine,receipt,f.verifier()),"Save failed");ReceiptStore second(t.path/"receipts");auto raw=second.load(Product::filther,f.machine);check(raw&&*raw==receipt&&f.verifier().verify(*raw,Product::filther,f.machine),"Reload failed");}},
        {"Invalid receipt never overwrites saved receipt",[]{Fixture f;Temp t;ReceiptStore s(t.path/"receipts");auto receipt=f.receipt();check(s.save(Product::filther,f.machine,receipt,f.verifier()),"Save");check(!s.save(Product::filther,f.machine,receipt+"bad",f.verifier()),"Saved tamper");check(s.load(Product::filther,f.machine)==receipt,"Original lost");}},
        {"Removal is idempotent and offline signature remains inherently valid",[]{Fixture f;Temp t;ReceiptStore s(t.path/"receipts");auto receipt=f.receipt();check(s.save(Product::filther,f.machine,receipt,f.verifier()),"Save");check(s.remove(Product::filther,f.machine)&&s.remove(Product::filther,f.machine)&&!s.load(Product::filther,f.machine),"Remove");check(f.verifier().verify(receipt,Product::filther,f.machine).has_value(),"Perpetual receipt lost");}},
        {"Missing storage is safely unauthorised",[]{Temp t;LicensingSession session(Product::filther,testMachine(Platform::macos,"No receipt"),ReceiptStore(t.path/"missing"));check(!session.offlineStatus(),"Missing receipt authorised");}},
        {"Oversized/tampered local data cannot authorize",[]{Fixture f;Temp t;ReceiptStore s(t.path/"receipts");check(s.save(Product::filther,f.machine,f.receipt(),f.verifier()),"Save");std::ofstream(s.path(Product::filther,f.machine))<<std::string(4097,'x');check(!s.load(Product::filther,f.machine),"Oversized file loaded");}},
#ifndef _WIN32
        {"POSIX private permissions and symlink rejection",[]{Fixture f;Temp t;ReceiptStore s(t.path/"receipts");check(s.save(Product::filther,f.machine,f.receipt(),f.verifier()),"Save");struct stat st{};auto p=s.path(Product::filther,f.machine);check(stat(p.c_str(),&st)==0&&(st.st_mode&077)==0,"Permissions");auto target=t.path/"target";fs::rename(p,target);fs::create_symlink(target,p);check(!s.load(Product::filther,f.machine),"Symlink followed");}},
#endif
    };
    std::size_t passed=0;
    for(const auto& t:tests){try{t.second();++passed;std::cout<<"PASS: "<<t.first<<"\n";}catch(const std::exception& e){std::cerr<<"FAIL: "<<t.first<<" — "<<e.what()<<"\n";}}
    std::cout<<passed<<"/"<<tests.size()<<" passed\n";
    return passed==tests.size()?0:1;
}
