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
        check(!v.verify(receipt,Product::crammitMac,f.machine),"unsupported product");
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
            check(!detail::makeBody(op,Product::crammitMac,f.machine,key),"unsupported product");
        }
        Json::Value response;
        response["environment"]="production";response["operation"]="activate";response["status"]="active";
        response["product"]="filther";response["active_slots"]=1;response["activation_limit"]=3;
        response["offline_receipt"]=receipt;
        Json::StreamWriterBuilder b;b["indentation"]="";
        auto parse=[&](Operation op,long http=200){return detail::parseReply(http,Json::writeString(b,response),op,Product::filther,f.machine,v);};
        check(parse(Operation::activate).receipt==receipt,"production response");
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
        check(!s.save(Product::filther,f.machine,"bad",v)&&s.load(Product::filther,f.machine)==receipt,"invalid overwrite");
        ReceiptStore dev(t.path/"sandbox-v1");check(!dev.load(Product::filther,f.machine),"shared sandbox path");
        std::atomic_bool cancel{true};LicensingSession session(Product::filther,f.machine,s);
        for(auto op:{Operation::activate,Operation::validate,Operation::deactivate}){
            auto result=session.perform(op,key,RequestOptions{&cancel,5000,15000});
            check(result.reply.status==Status::cancelled&&!result.localStateUpdated&&s.load(Product::filther,f.machine)==receipt,"cancelled request");
        }
        check(!session.offlineStatus(),"fixture must not authorize live session");
        check(s.remove(Product::filther,f.machine)&&!s.load(Product::filther,f.machine),"remove");
        std::cout<<"PASS: production-only receipt storage and cancellation; no network used\n";
        return 0;
    }catch(const std::exception& e){std::cerr<<"FAIL: "<<e.what()<<"\n";return 1;}
}
