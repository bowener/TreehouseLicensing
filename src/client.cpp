#include "internal.hpp"
#include <curl/curl.h>
#include <openssl/crypto.h>
#include <climits>
#include <memory>

namespace treehouse::licensing {
std::string_view code(Status s) noexcept {
    switch(s) {
        case Status::active:return "active";
        case Status::released:return "released";
        case Status::notActivated:return "not_activated";
        case Status::invalidInput:return "invalid_input";
        case Status::invalidLicense:return "invalid_license";
        case Status::slotsFull:return "slots_full";
        case Status::platformMismatch:return "platform_mismatch";
        case Status::unavailable:return "unavailable";
        case Status::rateLimited:return "rate_limited";
        case Status::unauthorized:return "unauthorized";
        case Status::unconfirmed:return "unconfirmed";
        case Status::invalidResponse:return "invalid_response";
        case Status::cancelled:return "cancelled";
    }
    return "unconfirmed";
}
namespace detail {
std::optional<std::string> makeBody(Operation op,Product p,const Machine& m,std::string_view key) {
#ifdef THS_PRODUCTION_LICENSING
    constexpr std::string_view prefix = "THS-PROD-";
#else
    constexpr std::string_view prefix = "THS-SBX-";
#endif
    if(!compatible(p,m.platform)||!validMachine(m)||key.substr(0,prefix.size())!=prefix||
        !hex64(key.substr(prefix.size())))return std::nullopt;
    if(op!=Operation::activate&&op!=Operation::validate&&op!=Operation::deactivate)return std::nullopt;
    Json::Value obj(Json::objectValue);
    obj["license_key"]=std::string(key);
    obj["product"]=std::string(code(p));
    obj["fingerprint"]=m.fingerprint;
    obj["platform"]=std::string(code(m.platform));
    if(op==Operation::activate)obj["machine_name"]=m.name;
    Json::StreamWriterBuilder builder;
    builder["indentation"]="";
    auto body=Json::writeString(builder,obj);
    return body.size()<=4096?std::optional<std::string>(std::move(body)):std::nullopt;
}
Reply parseReply(long http,std::string_view body,Operation op,Product p,const Machine& m,const ReceiptVerifier& v) {
    Reply r;
    r.httpStatus=http;
    if(http==401){r.status=Status::unauthorized;return r;}
    if(http==429){r.status=Status::rateLimited;return r;}
    if(http==503){r.status=Status::unconfirmed;return r;}
    auto o=parseObject(body,16384);
    if(http!=200) {
        r.status=Status::unconfirmed;
        if(http==403) {
#ifdef THS_PRODUCTION_LICENSING
            r.status=o&&stringEquals(*o,"environment","production")&&stringEquals(*o,"status","invalid_license")?Status::invalidLicense:Status::unavailable;
#else
            r.status=o&&stringEquals(*o,"status","invalid_license")?Status::invalidLicense:Status::unavailable;
#endif
        } else if(http==400) r.status=Status::invalidInput;
        else if(http==409&&o) {
            if(stringEquals(*o,"status","slots_full"))r.status=Status::slotsFull;
            else if(stringEquals(*o,"status","platform_mismatch"))r.status=Status::platformMismatch;
        }
        return r;
    }
    r.status=Status::invalidResponse;
    if(!o)return r;
    const auto& obj=*o;
    auto integer=[&](const char* f){return (obj[f].type()==Json::intValue||obj[f].type()==Json::uintValue)&&obj[f].isInt();};
#ifdef THS_PRODUCTION_LICENSING
    if(!stringEquals(obj,"environment","production")||obj.isMember("sandbox")||
#else
    if(!obj["sandbox"].isBool()||!obj["sandbox"].asBool()||
#endif
        !stringEquals(obj,"operation",code(op))||!stringEquals(obj,"product",code(p))||
        !obj["status"].isString()||!integer("active_slots")||!integer("activation_limit"))return r;
    int count=obj["active_slots"].asInt(),limit=obj["activation_limit"].asInt();
    if(count<0||limit<1||limit>65535||count>limit)return r;
#ifdef THS_PRODUCTION_LICENSING
    if(limit!=3)return r; // v0.8.8 owner pilot contract
#endif
    const auto s=obj["status"].asString();
    if(op==Operation::activate) {
        if(s!="active"||count<1||!obj["offline_receipt"].isString())return r;
        const auto receipt=obj["offline_receipt"].asString();
        if(!v.verify(receipt,p,m))return r;
        r.receipt=receipt;
        r.status=Status::active;
    } else {
        if(obj.isMember("offline_receipt"))return r;
        if(s=="active"&&op==Operation::validate&&count>0)r.status=Status::active;
        else if(s=="released")r.status=Status::released;
        else if(s=="not_activated")r.status=Status::notActivated;
        else return r;
    }
    r.activeSlots=count; r.activationLimit=limit;
    return r;
}
}
namespace {
struct CleanString {
    std::string value;
    ~CleanString(){if(!value.empty())OPENSSL_cleanse(value.data(),value.size());}
};
struct Headers {
    curl_slist* list=nullptr;
    ~Headers(){curl_slist_free_all(list);}
    bool add(const char* v){auto* next=curl_slist_append(list,v);if(!next)return false;list=next;return true;}
};
std::size_t receive(char* data,std::size_t size,std::size_t nmemb,void* context) noexcept {
    try {
        auto& body=*static_cast<std::string*>(context);
        if(size&&nmemb>16384/size)return 0;
        auto n=size*nmemb;
        if(n>16384-body.size())return 0;
        body.append(data,n);return n;
    }catch(...){return 0;}
}
bool cancelled(const RequestOptions& options) noexcept {
    return options.cancel && options.cancel->load(std::memory_order_relaxed);
}
bool validOptions(const RequestOptions& options) noexcept {
    return options.connectTimeoutMs > 0 && options.connectTimeoutMs <= 10000 &&
        options.totalTimeoutMs > 0 && options.totalTimeoutMs <= 90000 &&
        options.connectTimeoutMs <= options.totalTimeoutMs;
}

enum class Transfer { completed, failed, cancelled };
// A single easy handle in a multi handle, owned exclusively by the worker.
// Poll with a short wait, even while the server is not sending any bytes.
Transfer performCancellable(CURL* easy, const RequestOptions& options) noexcept {
    if(cancelled(options)) return Transfer::cancelled;
    const auto* info = curl_version_info(CURLVERSION_NOW);
    // A blocking resolver could defeat cancellation/timeouts with NOSIGNAL.
    if(!info || !(info->features & CURL_VERSION_ASYNCHDNS)) return Transfer::failed;
    std::unique_ptr<CURLM, decltype(&curl_multi_cleanup)> multi(curl_multi_init(), curl_multi_cleanup);
    if(!multi || curl_multi_add_handle(multi.get(), easy) != CURLM_OK) return Transfer::failed;
    Transfer result = Transfer::failed;
    for(;;) {
        if(cancelled(options)) { result = Transfer::cancelled; break; }
        int running = 0;
        if(curl_multi_perform(multi.get(), &running) != CURLM_OK) break;
        // If the transfer finished, consume that result rather than suggesting
        // that an already confirmed server response was cancelled.
        int pending = 0;
        bool done = false;
        while(auto* msg = curl_multi_info_read(multi.get(), &pending)) {
            if(msg->msg == CURLMSG_DONE && msg->easy_handle == easy) {
                done = true;
                if(msg->data.result == CURLE_OK) result = Transfer::completed;
                break;
            }
        }
        if(done || !running) break;
        if(cancelled(options)) { result = Transfer::cancelled; break; }
        if(curl_multi_poll(multi.get(), nullptr, 0, 100, nullptr) != CURLM_OK) break;
    }
    curl_multi_remove_handle(multi.get(), easy);
    return result;
}
#ifndef THS_PRODUCTION_LICENSING
bool validCredential(std::string_view s,bool username) {
    if(s.size()>1024)return false;
    for(unsigned char c:s)if(c<0x20||c==0x7f||(username&&c==':'))return false;
    return true;
}
#endif
}
#ifdef THS_PRODUCTION_LICENSING
Reply ProductionClient::request(Operation op,Product p,const Machine& m,std::string_view license,
                                const RequestOptions& options) const {
#else
Reply SandboxClient::request(Operation op,Product p,const Machine& m,std::string_view license,
                             std::string_view user,std::string_view password,
                             const RequestOptions& options) const {
#endif
    Reply reply;
    try {
        if(!validOptions(options)) {reply.status=Status::invalidInput;return reply;}
        if(cancelled(options)) {reply.status=Status::cancelled;return reply;}
        auto input=detail::makeBody(op,p,m,license);
#ifdef THS_PRODUCTION_LICENSING
        if(!input)
#else
        if(!input||!validCredential(user,true)||!validCredential(password,false)||
            (user.empty()&&!password.empty()))
#endif
        {reply.status=Status::invalidInput;return reply;}
        CleanString body{std::move(*input)};
        // libcurl process-global initialization is intentionally retained for process lifetime.
        static const CURLcode initialized=curl_global_init(CURL_GLOBAL_DEFAULT);
        if(initialized!=CURLE_OK)return reply;
        Headers headers;
        if(!headers.add("Content-Type: application/json")||!headers.add("Accept: application/json")||
            !headers.add("Cache-Control: no-store")||!headers.add("Expect:"))return reply;
#ifdef THS_PRODUCTION_LICENSING
        const auto url=std::string("https://the-treehouse-studio.com/?rest_route=/ths-production/v1/")+std::string(code(op));
        constexpr auto agent = "TreehouseLicensing-Production/0.3.0";
#else
        const auto url=std::string("https://the-treehouse-studio.com/dev/?rest_route=/ths-sandbox/v1/")+std::string(code(op));
        constexpr auto agent = "TreehouseLicensing-Sandbox/0.2.1";
        CleanString usr{std::string(user)},pwd{std::string(password)};
#endif
        std::string response;
        std::unique_ptr<CURL,decltype(&curl_easy_cleanup)> curl(curl_easy_init(),curl_easy_cleanup);
        if(!curl)return reply;
        auto set=[&](CURLoption opt,auto value){return curl_easy_setopt(curl.get(),opt,value)==CURLE_OK;};
        if(!set(CURLOPT_URL,url.c_str())||!set(CURLOPT_PROTOCOLS_STR,"https")||
            !set(CURLOPT_FOLLOWLOCATION,0L)||!set(CURLOPT_PROXY,"")||!set(CURLOPT_NETRC,CURL_NETRC_IGNORED)||
            !set(CURLOPT_SSL_VERIFYPEER,1L)||!set(CURLOPT_SSL_VERIFYHOST,2L)||
            !set(CURLOPT_SSLVERSION,CURL_SSLVERSION_TLSv1_2)||
            !set(CURLOPT_NOSIGNAL,1L)||!set(CURLOPT_CONNECTTIMEOUT_MS,options.connectTimeoutMs)||
            !set(CURLOPT_TIMEOUT_MS,options.totalTimeoutMs)||!set(CURLOPT_POST,1L)||
            !set(CURLOPT_POSTFIELDS,body.value.data())||!set(CURLOPT_POSTFIELDSIZE,static_cast<long>(body.value.size()))||
            !set(CURLOPT_HTTPHEADER,headers.list)||!set(CURLOPT_USERAGENT,agent)||
            !set(CURLOPT_WRITEFUNCTION,&receive)||!set(CURLOPT_WRITEDATA,&response))return reply;
#ifndef THS_PRODUCTION_LICENSING
        if(!user.empty()&&(!set(CURLOPT_HTTPAUTH,CURLAUTH_BASIC)||!set(CURLOPT_USERNAME,usr.value.c_str())||
            !set(CURLOPT_PASSWORD,pwd.value.c_str())))return reply;
#endif
        // No retries, no raw error/body logging.
        if(options.cancel) {
            auto transfer=performCancellable(curl.get(),options);
            if(transfer==Transfer::cancelled) {reply.status=Status::cancelled;return reply;}
            if(transfer!=Transfer::completed)return reply;
        } else if(curl_easy_perform(curl.get())!=CURLE_OK)return reply;
        long http=0;
        if(curl_easy_getinfo(curl.get(),CURLINFO_RESPONSE_CODE,&http)!=CURLE_OK)return reply;
        return detail::parseReply(http,response,op,p,m,ReceiptVerifier());
    } catch(...){return reply;}
}
}
