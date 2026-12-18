#include "treehouse/licensing.hpp"
#include <iostream>
#include <stdexcept>
#include <string>
#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#else
#include <termios.h>
#include <unistd.h>
#endif

using namespace treehouse::licensing;
namespace {
std::string prompt(const char* label) {
    std::cout<<label<<std::flush;
    std::string s;
    if(!std::getline(std::cin,s))throw std::runtime_error("Input ended.");
    return s;
}
std::string hidden(const char* label) {
#ifdef _WIN32
    HANDLE h=GetStdHandle(STD_INPUT_HANDLE);DWORD old=0;
    if(h==INVALID_HANDLE_VALUE||!GetConsoleMode(h,&old)||!SetConsoleMode(h,old&~ENABLE_ECHO_INPUT))
        throw std::runtime_error("Interactive console required for hidden input.");
    struct Restore{HANDLE h;DWORD m;~Restore(){SetConsoleMode(h,m);std::cout<<'\n';}} restore{h,old};
#else
    termios old{};
    if(tcgetattr(STDIN_FILENO,&old)!=0)throw std::runtime_error("Interactive terminal required for hidden input.");
    auto next=old;next.c_lflag&=~ECHO;
    if(tcsetattr(STDIN_FILENO,TCSAFLUSH,&next)!=0)throw std::runtime_error("Cannot disable terminal echo.");
    struct Restore{termios state;~Restore(){tcsetattr(STDIN_FILENO,TCSANOW,&state);std::cout<<'\n';}} restore{old};
#endif
    return prompt(label);
}
Product product(std::string value) {
    if(value.empty()||value=="filther")return Product::filther;
    if(value=="granmaster")return Product::granmaster;
    if(value=="crammit-mac")return Product::crammitMac;
    if(value=="crammit-win")return Product::crammitWindows;
    throw std::runtime_error("Unknown product.");
}
}
int main() {
    try {
        std::cout<<"TreehouseLicensing v0.2.1 — DEVELOPMENT / SANDBOX ONLY\n"
                   "No real software entitlement. No production endpoints.\n";
        auto p=product(prompt("Product [filther]: "));
        auto mode=prompt("Machine mode [native] (s = synthetic test): ");
        const bool synthetic=mode=="s";
        if(!synthetic&&!mode.empty()&&mode!="native"&&mode!="n")
            throw std::runtime_error("Unknown machine mode.");
        Machine machine{};
        if(synthetic) {
#ifdef _WIN32
            auto platform=Platform::windows;
#else
            auto platform=Platform::macos;
#endif
            auto label=prompt("Synthetic machine label [Desktop API Mac]: ");
            if(label.empty())label="Desktop API Mac";
            machine=testMachine(platform,label);
            auto overrideFp=prompt("Existing test fingerprint (or Return): ");
            if(!overrideFp.empty())machine.fingerprint=overrideFp;
        } else {
            auto label=prompt("Machine name (Return for generic name): ");
            auto real=nativeMachine(label);
            if(!real) {
                std::cerr<<"Native machine identity unavailable. No request was sent. "
                            "Synthetic tests require explicit mode s.\n";
                return 1;
            }
            machine=std::move(*real);
        }
        ReceiptStore store(ReceiptStore::defaultDirectory());
        LicensingSession session(p,machine,store);
        std::cout<<(synthetic?"Synthetic":"Native")<<" fingerprint: "<<machine.fingerprint<<"\n"
                 <<"Sandbox key ID: "<<ReceiptVerifier().keyId()<<"\n";
        auto offline=[&] {
            auto info=session.offlineStatus();
            if(info)std::cout<<"OFFLINE: VERIFIED (sandbox, no expiry), activation ID "<<info->activationId<<"\n";
            else std::cout<<"OFFLINE: no valid locally stored sandbox receipt\n";
        };
        offline();
        std::string license,user,password;
        bool credentials=false;
        for(;;) {
            auto c=prompt("\n[a]ctivate [v]alidate online [d]eactivate [o]ffline check [q]uit: ");
            if(c=="q")return 0;
            if(c=="o"){offline();continue;}
            if(c!="a"&&c!="v"&&c!="d")continue;
            if(c=="d"&&prompt("Release the slot and delete this local receipt? Old offline copies still work. Type yes: ")!="yes")continue;
            if(!credentials) {
                license=hidden("Paste CURRENT sandbox licence key (hidden): ");
                user=prompt("Development HTTP Basic Auth username (blank if none): ");
                if(!user.empty())password=hidden("Development HTTP Basic Auth password (hidden): ");
                credentials=true;
            }
            auto op=c=="a"?Operation::activate:c=="v"?Operation::validate:Operation::deactivate;
            auto result=session.perform(op,license,user,password);
            const auto& r=result.reply;
            std::cout<<"HTTP "<<r.httpStatus<<" | "<<code(r.status)<<"\n";
            if(r.activeSlots>=0)std::cout<<"Slots: "<<r.activeSlots<<" / "<<r.activationLimit<<"\n";
            if(op==Operation::activate&&r.status==Status::active)
                std::cout<<(result.localStateUpdated?"Signature verified and receipt stored.\n":"Server activated, but saving the verified receipt failed. Try the same machine again.\n");
            if(op==Operation::deactivate&&(r.status==Status::released||r.status==Status::notActivated))
                std::cout<<(result.localStateUpdated?"Server slot confirmed released; local receipt removed.\n":"Server slot released, but local receipt removal failed. Check storage and repeat the same request.\n");
            if(r.status==Status::invalidLicense||r.status==Status::unauthorized||r.status==Status::invalidInput)credentials=false;
            if(r.status==Status::unconfirmed||r.status==Status::invalidResponse)
                std::cout<<"Outcome unconfirmed. No automatic retry. Existing offline authorization was not changed.\n";
            offline();
        }
    }catch(const std::exception&){std::cerr<<"Unable to complete the test. Check product, machine identity, terminal and receipt storage.\n";return 1;}
}
