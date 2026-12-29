#include "internal.hpp"
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <atomic>
#include <fstream>
#include <iostream>
#include <memory>
#include <stdexcept>
using namespace treehouse::licensing;
namespace fs=std::filesystem;
namespace {
void check(bool b,const char* msg){if(!b)throw std::runtime_error(msg);}
struct Fixture {
    std::unique_ptr<EVP_PKEY,decltype(&EVP_PKEY_free)> key{nullptr,EVP_PKEY_free};
    std::string pub, id;
    Machine machine=testMachine(Platform::macos,"Production fixture");
    Fixture(){
        unsigned char seed[32],raw[32]; std::size_t n=32;
        check(RAND_bytes(seed,32)==1,"random seed");
        key.reset(EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519,nullptr,seed,32));
        check(key&&EVP_PKEY_get_raw_public_key(key.get(),raw,&n)==1&&n==32,"key");
        constexpr char h[]="0123456789abcdef";
        for(auto b:raw){pub+=h[b>>4];pub+=h[b&15];}
        id=ReceiptVerifier(pub).keyId();
    }
    std::string payload() {
        return "{\"type\":\"ths-production-activation-v1\",\"environment\":\"production\",\"key_id\":\""+id+
            "\",\"license_id\":7,\"product\":\"filther\",\"activation_id\":8,\"machine_hash\":\""+
            detail::sha256("ths-production-machine-v1|"+machine.fingerprint)+
            "\",\"platform\":\"macos\",\"activated_at\":\"2026-12-19 21:00:00\",\"expires_at\":null}";
    }
    std::string sign(const std::string& raw,std::string domain=std::string(receiptDomain)){
        std::string bytes=domain+detail::encode64(reinterpret_cast<const unsigned char*>(raw.data()),raw.size());
        unsigned char sig[64]; std::size_t n=64;
        std::unique_ptr<EVP_MD_CTX,decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(),EVP_MD_CTX_free);
        check(ctx&&EVP_DigestSignInit(ctx.get(),nullptr,nullptr,nullptr,key.get())==1&&
              EVP_DigestSign(ctx.get(),sig,&n,reinterpret_cast<const unsigned char*>(bytes.data()),bytes.size())==1&&n==64,"sign");
        return bytes+"."+detail::encode64(sig,n);
    }
};
std::string replace(std::string s,std::string_view from,std::string_view to){
    auto i=s.find(from);check(i!=std::string::npos,"fixture replacement");s.replace(i,from.size(),to);return s;
}
struct Temp{
    fs::path path;
    Temp() {
        unsigned char random[32];check(RAND_bytes(random,32)==1,"temp random");
        path=fs::temp_directory_path()/("ths-prod-tests-"+detail::sha256(std::string_view(reinterpret_cast<char*>(random),32)));
        check(fs::create_directory(path),"temp directory");
    }
    ~Temp(){std::error_code e;fs::remove_all(path,e);}
};
}
int main(){
    try{
        Fixture f,g; ReceiptVerifier v(f.pub);
        auto payload=f.payload();auto receipt=f.sign(payload);
        auto verified=v.verify(receipt,Product::filther,f.machine);
        check(verified&&verified->licenseId==7&&verified->activationId==8,"valid production receipt");
        check(!ReceiptVerifier().verify(receipt,Product::filther,f.machine),"fixture key accepted by live pin");
        check(!ReceiptVerifier(g.pub).verify(receipt,Product::filther,f.machine),"wrong signer");
        check(!v.verify(receipt,Product::granmaster,f.machine),"wrong product");
        check(!v.verify(receipt,Product::crammitMac,f.machine),"Filther receipt must not activate Crammit");
        check(compatible(Product::crammitMac,Platform::macos) &&
              !compatible(Product::crammitMac,Platform::windows) &&
              !compatible(Product::crammitWindows,Platform::macos) &&
              compatible(Product::crammitWindows,Platform::windows),"Crammit production platform boundary");
        check(compatible(Product::filther,Platform::macos) && compatible(Product::filther,Platform::windows) &&
              compatible(Product::granmaster,Platform::macos) && compatible(Product::granmaster,Platform::windows),
              "existing production products changed");
        const auto crammitPayload=replace(payload,"\"product\":\"filther\"","\"product\":\"crammit-mac\"");
        const auto crammitReceipt=f.sign(crammitPayload);
        auto crammitVerified=v.verify(crammitReceipt,Product::crammitMac,f.machine);
        check(crammitVerified&&crammitVerified->licenseId==7&&crammitVerified->activationId==8,
              "valid Crammit Mac production receipt");
        check(!ReceiptVerifier().verify(crammitReceipt,Product::crammitMac,f.machine),"fixture key accepted by live pin");
        check(!v.verify(crammitReceipt,Product::filther,f.machine) &&
              !v.verify(crammitReceipt,Product::granmaster,f.machine),"Crammit receipt must not activate another product");
        check(!v.verify(f.sign(crammitPayload,"THS-SANDBOX-ACTIVATION-V1."),Product::crammitMac,f.machine),
              "Crammit sandbox receipt domain accepted");
        auto wrongPlatform=f.machine;wrongPlatform.platform=Platform::windows;
        auto wrongPlatformPayload=replace(crammitPayload,"\"platform\":\"macos\"","\"platform\":\"windows\"");
        check(!v.verify(f.sign(wrongPlatformPayload),Product::crammitMac,wrongPlatform),
              "signed Crammit Mac receipt cannot authorize Windows");
        const auto windowsMachine=testMachine(Platform::windows,"Production Windows fixture");
        auto windowsPayload=replace(wrongPlatformPayload,"\"product\":\"crammit-mac\"","\"product\":\"crammit-win\"");
        windowsPayload=replace(windowsPayload,detail::sha256("ths-production-machine-v1|"+f.machine.fingerprint),
            detail::sha256("ths-production-machine-v1|"+windowsMachine.fingerprint));
        const auto windowsReceipt=f.sign(windowsPayload);
        const auto windowsVerified=v.verify(windowsReceipt,Product::crammitWindows,windowsMachine);
        check(windowsVerified&&windowsVerified->licenseId==7&&windowsVerified->activationId==8,
              "valid Crammit Windows production receipt");
        check(!ReceiptVerifier().verify(windowsReceipt,Product::crammitWindows,windowsMachine),"fixture key accepted by live pin");
        check(!v.verify(windowsReceipt,Product::crammitMac,f.machine)&&
              !v.verify(crammitReceipt,Product::crammitWindows,windowsMachine)&&
              !v.verify(windowsReceipt,Product::filther,windowsMachine)&&
              !v.verify(windowsReceipt,Product::granmaster,windowsMachine)&&
              !v.verify(windowsReceipt,Product::crammitWindows,wrongPlatform),
              "Windows receipt product, platform and machine isolation");
        check(!v.verify(f.sign(windowsPayload,"THS-SANDBOX-ACTIVATION-V1."),Product::crammitWindows,windowsMachine),
              "Windows sandbox receipt domain accepted");
        auto wrongMachine=f.machine;wrongMachine.fingerprint=std::string(64,'1');
        check(!v.verify(crammitReceipt,Product::crammitMac,wrongMachine),"Crammit receipt accepted on wrong machine");
        std::cout<<"PASS: Crammit Mac and Windows production receipts, product and platform isolation\n";
        auto other=f.machine;other.platform=Platform::windows;
        check(!v.verify(receipt,Product::filther,other),"wrong platform");
        other=f.machine;other.fingerprint=std::string(64,'1');
        check(!v.verify(receipt,Product::filther,other),"wrong machine");
        other=f.machine;other.name="New name";
        check(v.verify(receipt,Product::filther,other).has_value(),"renamed machine");
        for(auto domain:{"THS-SANDBOX-ACTIVATION-V1.","THS-RELEASE-REHEARSAL-V1."})
            check(!v.verify(f.sign(payload,domain),Product::filther,f.machine),"wrong receipt domain");
        auto tampered=receipt; auto i=tampered.find('.')+4; tampered[i]=tampered[i]=='A'?'B':'A';
        check(!v.verify(tampered,Product::filther,f.machine),"payload tamper");
        tampered=receipt;i=tampered.rfind('.')+4;tampered[i]=tampered[i]=='A'?'B':'A';
        check(!v.verify(tampered,Product::filther,f.machine),"signature tamper");
        for(auto invalid:{
            replace(payload,"\"production\"","\"sandbox\""),
            replace(payload,"\"production\"","\"rehearsal\""),
            replace(payload,"\"license_id\":7","\"license_id\":7.0"),
            replace(payload,"\"license_id\":7","\"license_id\":0"),
            replace(payload,"\"license_id\":7","\"license_id\":7,\"license_id\":7"),
            replace(payload,"\"license_id\":7","\"license_id\":7,\"extra\":null"),
            replace(payload,"\"expires_at\":null","\"expires_at\":\"2099-01-01\""),
            replace(payload,",\"expires_at\":null",""),
            replace(payload,"2026-12-19","2026-02-29"),
            replace(payload,"\"product\":\"filther\"","\"product\":\"granmaster\""),
            replace(payload,"\"type\":","\"type\": "),
            replace(payload,"\"license_id\":7,\"product\":\"filther\"","\"product\":\"filther\",\"license_id\":7"),
            replace(payload,f.id,std::string(64,'0')),
            replace(payload,detail::sha256("ths-production-machine-v1|"+f.machine.fingerprint),
                            detail::sha256("ths-sandbox-machine-v1|"+f.machine.fingerprint))
        }) check(!v.verify(f.sign(invalid),Product::filther,f.machine),"malformed signed claim accepted");
        check(!v.verify(receipt+".",Product::filther,f.machine),"trailing data");
        std::cout<<"PASS: strict production Ed25519 receipt, canonical schema and environment isolation\n";

        const auto key="THS-PROD-"+std::string(64,'a');
        for(auto op:{Operation::activate,Operation::validate,Operation::deactivate}){
            auto body=detail::makeBody(op,Product::filther,f.machine,key);
            check(body.has_value(),"production request");
            auto obj=detail::parseObject(*body,4096);
            check(obj&&obj->size()==(op==Operation::activate?5:4)&&
                  (*obj)["license_key"].asString()==key,"exact request shape");
            for(auto prefix:{"THS-SBX-","THS-RH-","THS-RHC-"})
                check(!detail::makeBody(op,Product::filther,f.machine,prefix+std::string(64,'a')),"nonproduction key");
            auto crammitBody=detail::makeBody(op,Product::crammitMac,f.machine,key);
            check(crammitBody.has_value(),"Crammit Mac production request");
            auto crammitObj=detail::parseObject(*crammitBody,4096);
            check(crammitObj&&(*crammitObj)["product"].asString()=="crammit-mac"&&
                  (*crammitObj)["platform"].asString()=="macos"&&
                  (*crammitObj)["license_key"].asString()==key,"Crammit request product/platform");
            for(auto prefix:{"THS-SBX-","THS-RH-","THS-RHC-"})
                check(!detail::makeBody(op,Product::crammitMac,f.machine,prefix+std::string(64,'a')),
                      "nonproduction key accepted for Crammit Mac");
            check(!detail::makeBody(op,Product::crammitMac,wrongPlatform,key)&&
                  !detail::makeBody(op,Product::crammitWindows,f.machine,key),"Crammit production platform mismatch");
            auto windowsBody=detail::makeBody(op,Product::crammitWindows,windowsMachine,key);
            check(windowsBody.has_value(),"Windows production request");
            auto windowsObj=detail::parseObject(*windowsBody,4096);
            check(windowsObj&&(*windowsObj)["product"].asString()=="crammit-win"&&
                  (*windowsObj)["platform"].asString()=="windows"&&
                  (*windowsObj)["license_key"].asString()==key,"Windows request product/platform");
            for(auto prefix:{"THS-SBX-","THS-RH-","THS-RHC-"})
                check(!detail::makeBody(op,Product::crammitWindows,windowsMachine,prefix+std::string(64,'a')),
                      "nonproduction key accepted for Crammit Windows");
        }
        Json::Value response;
        response["environment"]="production";response["operation"]="activate";response["status"]="active";
        response["product"]="filther";response["active_slots"]=1;response["activation_limit"]=3;
        response["offline_receipt"]=receipt;
        Json::StreamWriterBuilder b;b["indentation"]="";
        auto parse=[&](Operation op,long http=200){return detail::parseReply(http,Json::writeString(b,response),op,Product::filther,f.machine,v);};
        check(parse(Operation::activate).receipt==receipt,"production response");
        auto crammitResponse=response;
        crammitResponse["product"]="crammit-mac";
        crammitResponse["offline_receipt"]=crammitReceipt;
        auto parseCrammit=[&](Operation op){return detail::parseReply(200,Json::writeString(b,crammitResponse),
            op,Product::crammitMac,f.machine,v);};
        check(parseCrammit(Operation::activate).receipt==crammitReceipt,"Crammit production activation response");
        crammitResponse["offline_receipt"]=receipt;
        check(parseCrammit(Operation::activate).status==Status::invalidResponse,"wrong product receipt in Crammit response");
        crammitResponse["offline_receipt"]=crammitReceipt;crammitResponse["activation_limit"]=4;
        check(parseCrammit(Operation::activate).status==Status::invalidResponse,"Crammit wrong activation limit");
        crammitResponse["activation_limit"]=3;crammitResponse["environment"]="sandbox";
        check(parseCrammit(Operation::activate).status==Status::invalidResponse,"Crammit sandbox response");
        crammitResponse["environment"]="production";crammitResponse["operation"]="validate";
        crammitResponse.removeMember("offline_receipt");
        check(parseCrammit(Operation::validate).status==Status::active,"Crammit validation response");
        crammitResponse["operation"]="deactivate";crammitResponse["status"]="released";crammitResponse["active_slots"]=0;
        check(parseCrammit(Operation::deactivate).status==Status::released,"Crammit release response");
        auto windowsResponse=response;
        windowsResponse["product"]="crammit-win";
        windowsResponse["offline_receipt"]=windowsReceipt;
        auto parseWindows=[&](Operation op){return detail::parseReply(200,Json::writeString(b,windowsResponse),
            op,Product::crammitWindows,windowsMachine,v);};
        check(parseWindows(Operation::activate).receipt==windowsReceipt,"Windows production activation response");
        windowsResponse["offline_receipt"]=crammitReceipt;
        check(parseWindows(Operation::activate).status==Status::invalidResponse,"Mac receipt in Windows response");
        windowsResponse["offline_receipt"]=windowsReceipt;windowsResponse["activation_limit"]=4;
        check(parseWindows(Operation::activate).status==Status::invalidResponse,"Windows wrong activation limit");
        windowsResponse["activation_limit"]=3;windowsResponse["environment"]="sandbox";
        check(parseWindows(Operation::activate).status==Status::invalidResponse,"Windows sandbox response");
        windowsResponse["environment"]="production";windowsResponse["operation"]="validate";
        windowsResponse.removeMember("offline_receipt");
        check(parseWindows(Operation::validate).status==Status::active,"Windows validation response");
        windowsResponse["operation"]="deactivate";windowsResponse["status"]="released";windowsResponse["active_slots"]=0;
        check(parseWindows(Operation::deactivate).status==Status::released,"Windows release response");
        response["environment"]="sandbox";check(parse(Operation::activate).status==Status::invalidResponse,"sandbox response");
        response["environment"]="production";response["sandbox"]=true;
        check(parse(Operation::activate).status==Status::invalidResponse,"mixed response");
        response.removeMember("sandbox");response["activation_limit"]=4;
        check(parse(Operation::activate).status==Status::invalidResponse,"wrong limit");
        response["activation_limit"]=3;response["offline_receipt"]="bad";
        check(parse(Operation::activate).status==Status::invalidResponse,"unverified receipt");
        response["operation"]="validate";response.removeMember("offline_receipt");
        check(parse(Operation::validate).status==Status::active,"validate");
        response["offline_receipt"]=receipt;check(parse(Operation::validate).status==Status::invalidResponse,"unexpected receipt");
        response.removeMember("offline_receipt");response["operation"]="deactivate";response["status"]="released";response["active_slots"]=0;
        check(parse(Operation::deactivate).status==Status::released,"release");
        response["status"]="invalid_license";check(parse(Operation::validate,403).status==Status::invalidLicense,"invalid licence");
        std::cout<<"PASS: live protocol request, strict response and key isolation\n";

        Temp t;ReceiptStore s(t.path/"production-v1");
        check(ReceiptStore::defaultDirectory().filename()=="production-v1","production namespace");
        check(s.save(Product::filther,f.machine,receipt,v),"save verified fixture");
        check(s.load(Product::filther,f.machine)==receipt,"reload fixture");
        check(s.save(Product::crammitMac,f.machine,crammitReceipt,v),"save verified Crammit fixture");
        check(s.path(Product::crammitMac,f.machine)!=s.path(Product::filther,f.machine) &&
              s.load(Product::crammitMac,f.machine)==crammitReceipt &&
              s.load(Product::filther,f.machine)==receipt,"separate production receipt per product");
        check(!s.save(Product::crammitMac,f.machine,receipt,v)&&
              s.load(Product::crammitMac,f.machine)==crammitReceipt,"wrong product receipt must not overwrite Crammit");
        check(!s.save(Product::filther,f.machine,"bad",v)&&s.load(Product::filther,f.machine)==receipt,"invalid overwrite");
        check(s.save(Product::crammitWindows,windowsMachine,windowsReceipt,v),"save verified Windows fixture");
        check(s.load(Product::crammitWindows,windowsMachine)==windowsReceipt,"reload Windows fixture");
        check(s.path(Product::crammitWindows,windowsMachine)!=s.path(Product::crammitMac,f.machine)&&
              s.load(Product::crammitMac,f.machine)==crammitReceipt,"separate Windows and Mac receipts");
        check(!s.save(Product::crammitWindows,windowsMachine,crammitReceipt,v)&&
              s.load(Product::crammitWindows,windowsMachine)==windowsReceipt,"Mac receipt must not overwrite Windows");
        ReceiptStore dev(t.path/"sandbox-v1");
        check(!dev.load(Product::crammitWindows,windowsMachine),"Windows sandbox namespace");
        check(!dev.load(Product::filther,f.machine)&&!dev.load(Product::crammitMac,f.machine),"shared sandbox path");
        std::atomic_bool cancel{true};LicensingSession session(Product::filther,f.machine,s);
        for(auto op:{Operation::activate,Operation::validate,Operation::deactivate}){
            auto result=session.perform(op,key,RequestOptions{&cancel,5000,15000});
            check(result.reply.status==Status::cancelled&&!result.localStateUpdated&&s.load(Product::filther,f.machine)==receipt,"cancelled request");
        }
        LicensingSession crammitSession(Product::crammitMac,f.machine,s);
        for(auto op:{Operation::activate,Operation::validate,Operation::deactivate}){
            auto result=crammitSession.perform(op,key,RequestOptions{&cancel,5000,15000});
            check(result.reply.status==Status::cancelled&&!result.localStateUpdated&&
                  s.load(Product::crammitMac,f.machine)==crammitReceipt,"cancelled Crammit request");
        }
        LicensingSession windowsSession(Product::crammitWindows,windowsMachine,s);
        for(auto op:{Operation::activate,Operation::validate,Operation::deactivate}){
            auto result=windowsSession.perform(op,key,RequestOptions{&cancel,5000,15000});
            check(result.reply.status==Status::cancelled&&!result.localStateUpdated&&
                  s.load(Product::crammitWindows,windowsMachine)==windowsReceipt,"cancelled Windows request");
        }
        check(!session.offlineStatus()&&!crammitSession.offlineStatus()&&!windowsSession.offlineStatus(),
              "fixture must not authorize live session");
        check(s.remove(Product::crammitWindows,windowsMachine)&&!s.load(Product::crammitWindows,windowsMachine)&&
              s.load(Product::crammitMac,f.machine)==crammitReceipt,"Windows removal must not affect Mac");
        check(s.remove(Product::crammitMac,f.machine)&&!s.load(Product::crammitMac,f.machine)&&
              s.load(Product::filther,f.machine)==receipt,"Crammit removal must not affect Filther");
        check(s.remove(Product::filther,f.machine)&&!s.load(Product::filther,f.machine),"remove");
        std::cout<<"PASS: production-only receipt storage and cancellation; no network used\n";
        return 0;
    }catch(const std::exception& e){std::cerr<<"FAIL: "<<e.what()<<"\n";return 1;}
}
