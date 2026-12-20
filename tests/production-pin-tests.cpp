#include "treehouse/licensing.hpp"
#include <iostream>
#include <type_traits>
using namespace treehouse::licensing;
#ifndef THS_PRODUCTION_LICENSING
#error Wrong protocol target
#endif
#ifdef THS_LICENSING_TEST_PIN
#error Test pin leaked into production library
#endif
static_assert(!std::is_constructible_v<ReceiptVerifier,std::string>,
              "Production public pin must not be configurable");
int main(){
    if(ReceiptVerifier().keyId()!="e82bc5bc4ae1974b4a839771063dd9a14017cf4ab10a5b1242e2dc78007a09bb" ||
       ReceiptStore::defaultDirectory().filename()!="production-v1" ||
       receiptDomain!="THS-PRODUCTION-ACTIVATION-V1.") return 1;
    auto m=testMachine(Platform::macos,"Pin test");
    const auto r=ProductionClient().request(Operation::activate,Product::filther,m,"THS-SBX-"+std::string(64,'0'));
    if(r.status!=Status::invalidInput||r.httpStatus!=0||!r.receipt.empty())return 1;
    std::cout<<"PASS: shipping interface locked to verified production key and domain\n";
}
