#include "benchmark.h"
// Common benchmark runner for the merge protocols.
// Round audits use synchronous message waves, independently of timed TCP runs.
#include "secure-join/Sort/PiLogStar.h"
#include "secure-join/Sort/PiMedian.h"
#include "secure-join/Sort/RootMerge.h"
#include "secure-join/Sort/QuickSort.h"
#include "coproto/Socket/LocalAsyncSock.h"
#include "coproto/Socket/BufferingSocket.h"
#include "coproto/Socket/AsioSocket.h"
#include "macoro/sync_wait.h"
#include "macoro/when_all.h"
#include <algorithm>
#include <chrono>
#include "macoro/start_on.h"
#include "macoro/thread_pool.h"
#include <ctime>
#include <system_error>
#ifdef __linux__
#include "clock_probe.hpp"
#endif
#include <iomanip>
#include <iostream>
#include <optional>
#include <random>
#ifdef __linux__
#include <sys/resource.h>
#endif

namespace {
using namespace secJoin;
bool observePhases = false;
struct Clock {
    using time_point = std::chrono::steady_clock::time_point;
    static time_point now() {
#ifdef __linux__
        if (!observePhases) {
            timespec ts{};
            if (clock_gettime(CLOCK_MONOTONIC_RAW, &ts) != 0)
                throw std::system_error(errno, std::generic_category(), "clock_gettime");
            return time_point(std::chrono::duration_cast<time_point::duration>(
                std::chrono::seconds(ts.tv_sec) + std::chrono::nanoseconds(ts.tv_nsec)));
        }
#endif
        return std::chrono::steady_clock::now();
    }
};
const char* phaseClockName() {
#ifdef __linux__
    if (!observePhases) return "CLOCK_MONOTONIC_RAW";
#endif
    return "steady_clock";
}
Clock::time_point phaseTime([[maybe_unused]] const char* name) {
#ifdef __linux__
    if (observePhases) return phase_probe::sampleTime(name);
#endif
    return Clock::now();
}
struct Options {
    std::string method="logstar", address="127.0.0.1:12123", leaf="batcher", pattern="random";
    u64 m=256,n=256,bits=32,block=4,base=16,depth=2,batch=0,concurrency=2,seed=1,terminal=8,pivots=1,reserve=0;
    oc::SdNoiseDistribution noise=CorGenerator::defaultNoise;
    std::string shuffleSchedule="streaming";
    std::vector<u64> children,cubes;
    unsigned poolThreads=0;
    int party=-1; bool audit=false, help=false, observe=false;
};
u64 integer(const std::string& v) {
    std::size_t end=0; if(v.empty()||v[0]=='-')throw std::invalid_argument("Expected unsigned integer");
    auto x=std::stoull(v,&end);if(end!=v.size())throw std::invalid_argument("Invalid integer");return x;
}
std::vector<u64> numbers(const std::string& v) {
    std::vector<u64> r;std::size_t a=0;
    do {auto b=v.find(',',a);r.push_back(integer(v.substr(a,b-a)));if(b==std::string::npos)break;a=b+1;}while(true);return r;
}
Options parse(const oc::CLP& cmd) {
    Options o;
    std::optional<u64> batchOverride, requestedWorkers;
    for (const auto& [key, values] : cmd.mKeyValues) {
        if (key == "bench" || key == "merge") continue;
        const auto k = "--" + (key.starts_with("-") ? key.substr(1) : key);
        if(k=="--audit-rounds"){o.audit=true;continue;}
        if(k=="--observe-phases"){o.observe=true;continue;}
        if(k=="--help" || k=="--h"){o.help=true;continue;}
        if(values.size()!=1)throw std::invalid_argument("Expected one value for " + k);
        const auto& v=values.front();
        if(k=="--method")o.method=v;else if(k=="--address")o.address=v;else if(k=="--leaf")o.leaf=v;else if(k=="--pattern")o.pattern=v;
        else if(k=="--m")o.m=integer(v);else if(k=="--n")o.n=integer(v);else if(k=="--bits")o.bits=integer(v);
        else if(k=="--block")o.block=integer(v);else if(k=="--base-case")o.base=integer(v);else if(k=="--max-depth")o.depth=integer(v);
        else if(k=="--children")o.children=numbers(v);else if(k=="--cube-blocks")o.cubes=numbers(v);
        else if(k=="--pool-threads")requestedWorkers=integer(v);
        else if(k=="--noise") {
            if(v=="stationary")o.noise=oc::SdNoiseDistribution::Stationary;
            else if(v=="regular")o.noise=oc::SdNoiseDistribution::Regular;
            else throw std::invalid_argument("Noise must be stationary or regular");
        }
        else if(k=="--shuffle-schedule") {
            if(v!="streaming" && v!="pipelined")throw std::invalid_argument("Shuffle schedule must be streaming or pipelined");
            o.shuffleSchedule=v;
        }
        else if(k=="--batch-size")batchOverride=integer(v);else if(k=="--concurrency")o.concurrency=integer(v);else if(k=="--seed")o.seed=integer(v);
        else if(k=="--terminal")o.terminal=integer(v);else if(k=="--pivots")o.pivots=integer(v);else if(k=="--reserve")o.reserve=integer(v);
        else if(k=="--party"){if(v!="0"&&v!="1")throw std::invalid_argument("Party must be 0/1");o.party=integer(v);}
        else throw std::invalid_argument("Unknown option: "+k);
    }
    const u64 workers = requestedWorkers.value_or(o.party < 0 ? 0 : 2);
    if (workers > 1024 || (workers && o.party < 0))
        throw std::invalid_argument("Worker pools require a network endpoint and at most 1024 threads");
    if (o.observe && o.party < 0) throw std::invalid_argument("Phase observation requires a network endpoint");
#ifndef __linux__
    if (o.observe) throw std::invalid_argument("Phase observation requires Linux");
#endif
    o.poolThreads = static_cast<unsigned>(workers);
    o.batch=batchOverride.value_or(CorGenerator::defaultBatchSize(o.noise));
    if(!o.m||o.m>o.n||o.n>(1ull<<24)||o.bits<1||o.bits>64||o.batch<1024||o.batch>(1ull<<26)||o.batch%256||!o.concurrency)
        throw std::invalid_argument("Invalid dimensions or correlation configuration");
    if(o.audit&&o.party!=-1)throw std::invalid_argument("Round audits run locally");
    if(o.pattern!="random"&&o.pattern!="duplicates"&&o.pattern!="equal"&&o.pattern!="max")throw std::invalid_argument("Unknown pattern");
    return o;
}
struct Protocol {
    std::unique_ptr<PiLogStar> logstar;std::unique_ptr<PiMedian> median;
    std::unique_ptr<RootMerge> root;std::unique_ptr<QuickSort> quick;
    void init(const Options& o,CorGenerator& c) {
        c.mGenState->mPipelineF4Corrections = (o.shuffleSchedule == "pipelined");
        if(o.method=="logstar") {if(o.m!=o.n)throw std::invalid_argument("Equal lengths required");logstar=std::make_unique<PiLogStar>();logstar->init(o.n,o.bits,c,{o.block,o.block,true,true,o.shuffleSchedule == "pipelined"});}
        else if(o.method=="median") {if(o.m!=o.n)throw std::invalid_argument("Equal lengths required");median=std::make_unique<PiMedian>();PiMedianOptions p;
            p.baseCase=o.base;p.maxDepth=o.depth;p.childSizes=o.children;p.cubeBlocks=o.cubes;
            if(o.leaf!="batcher"&&o.leaf!="allpairs")throw std::invalid_argument("Unknown leaf");
            p.leaf=o.leaf=="allpairs"?PiMedianLeaf::AllPairs:PiMedianLeaf::Batcher;median->init(o.n,o.bits,c,p);}
        else if(o.method=="quick") {quick=std::make_unique<QuickSort>();quick->init(o.m+o.n,o.bits,c,{o.terminal,o.reserve,o.pivots});}
        else {if(o.method!="cube"&&o.method!="sqrt"&&o.method!="batcher")throw std::invalid_argument("Unknown method");
            root=std::make_unique<RootMerge>(o.method=="cube"?RootMergeKind::CubeRoot:o.method=="sqrt"?RootMergeKind::SquareRoot:RootMergeKind::Batcher);
            root->init(o.m,o.n,o.bits,c,o.method=="batcher"?0:o.block);}
    }
    void startRequests() {
        if(logstar)logstar->preprocess();
        else if(median)median->preprocess();
        else if(root)root->preprocess();
        else quick->preprocess();
    }
    macoro::task<> prepare(coproto::Socket& s,PRNG& p) {
        if(logstar)co_await logstar->prepare(s,p);else if(median)co_await median->prepare(s,p);
        else if(root)co_await root->prepare(s,p);else co_await quick->prepare(s,p);
    }
    macoro::task<> merge(const BinMatrix& x,const BinMatrix& y,AdditivePerm& out,coproto::Socket& s,PRNG& p) {
        if(logstar)co_await logstar->merge(x,y,out,s,p);else if(median)co_await median->merge(x,y,out,s,p);
        else if(root)co_await root->merge(x,y,out,s,p);else co_await quick->merge(x,y,out,s);
    }
    u64 rounds()const {return logstar?logstar->onlineRoundBound():median?median->onlineRoundBound():root?root->onlineRoundBound():quick->stats().onlineRoundsWithoutRefills();}
    u64 ands()const {return logstar?logstar->paddedAnds():median?median->paddedAnds():root?root->paddedAnds():quick->stats().paddedAnds;}
};
struct Data {BinMatrix x,y;std::vector<u32> expected;};
Data data(const Options& o) {
    std::mt19937_64 rng(o.seed);std::vector<u64> x(o.m),y(o.n);u64 mask=o.bits==64?~u64(0):(1ull<<o.bits)-1;
    for(auto* list:{&x,&y}){for(auto& v:*list)v=o.pattern=="max"?mask:o.pattern=="equal"?mask/2:o.pattern=="duplicates"?(rng()%8)&mask:rng()&mask;std::sort(list->begin(),list->end());}
    Data d;d.x.resize(o.m,o.bits);d.y.resize(o.n,o.bits);
    for(u64 i=0;i<o.m;++i)for(u64 j=0;j<d.x.bytesPerEntry();++j)d.x(i,j)=x[i]>>(8*j);
    for(u64 i=0;i<o.n;++i)for(u64 j=0;j<d.y.bytesPerEntry();++j)d.y(i,j)=y[i]>>(8*j);
    u64 i=0,j=0;while(i<o.m||j<o.n)if(j==o.n||(i<o.m&&x[i]<=y[j]))d.expected.push_back(i++);else d.expected.push_back(o.m+j++);return d;
}
void verify(const AdditivePerm& a,const AdditivePerm& b,const Data& d) {
    if(a.size()!=d.expected.size()||b.size()!=a.size())throw std::runtime_error("Wrong output length");
    for(u64 i=0;i<a.size();++i)if((a.mShare[i]^b.mShare[i])!=d.expected[i])throw std::runtime_error("Incorrect stable merge");
}
template<class T>macoro::task<> checked(T t) {
    try {co_await std::move(t);}
    catch(const std::exception& e){std::cerr<<"Protocol task failed: "<<e.what()<<std::endl;std::_Exit(2);}
}
template<class... T>macoro::task<> finish(coproto::Socket& s,T... ts) {
    auto r=co_await macoro::when_all_ready(checked(std::move(ts))...);std::apply([](auto&... q){(q.result(),...);},r);co_await s.flush();
}
double ms(Clock::time_point a,Clock::time_point b){return std::chrono::duration<double,std::milli>(b-a).count();}
struct Measurement {double setup=0,generatorInit=0,offline=0,online=0;u64 offBytes=0,onBytes=0,offRounds=0,onRounds=0;};
void report(const Options& o,const Protocol& p,const Measurement& t) {
    const unsigned workers = o.poolThreads;
    u64 peakRss = 0;
#ifdef __linux__
    rusage r{};getrusage(RUSAGE_SELF,&r);peakRss=r.ru_maxrss;
#endif
    std::cout<<std::fixed<<std::setprecision(3)<<"{\"type\":\""<<(o.audit?"round_audit":"benchmark")<<"\",\"method\":\""<<o.method
        <<"\",\"m\":"<<o.m<<",\"n\":"<<o.n<<",\"key_bits\":"<<o.bits<<",\"party\":"<<o.party
        <<",\"real_crypto\":true,\"verified\":true,\"os_threads\":"<<(1+workers)<<",\"worker_pool_threads\":"<<workers<<",\"phase_clock\":\""<<phaseClockName()<<"\""<<",\"transport_revision\":\"separate-streams\",\"seed\":"<<o.seed<<",\"batch_size\":"<<o.batch
        <<",\"correlation_backend\":\"spin\",\"noise_mode\":\"" << (o.noise==oc::SdNoiseDistribution::Stationary?"stationary":"regular")
        <<"\",\"shuffle_schedule\":\""<<o.shuffleSchedule
        <<"\",\"cold_session\":true,\"generator_init_ms\":"<<t.generatorInit<<",\"setup_plus_offline_ms\":"<<(t.setup+t.offline)
        <<",\"correlation_concurrency\":"<<o.concurrency<<",\"setup_ms\":"<<t.setup<<",\"offline_ms\":"<<t.offline<<",\"online_ms\":"<<t.online
        <<",\"offline_sent_bytes\":"<<t.offBytes<<",\"online_sent_bytes\":"<<t.onBytes<<",\"peak_rss_kib\":"<<peakRss
        <<",\"online_round_bound\":"<<p.rounds()<<",\"padded_ands\":"<<p.ands();
    if(o.audit)std::cout<<",\"offline_rounds\":"<<t.offRounds<<",\"online_rounds_measured\":"<<t.onRounds;
    if(p.quick)std::cout<<",\"refills\":"<<p.quick->stats().refills<<",\"comparisons\":"<<p.quick->stats().comparisons;
#ifdef __linux__
    if (observePhases) phase_probe::report(std::cout);
#endif
    std::cout<<"}"<<std::endl;
}
// All four outbound vectors are captured before any is delivered. Every wave
// therefore contains only messages independent of receives in that same wave.
template<class T>u64 auditDrive(std::array<coproto::BufferingSocket,2>& s,std::array<coproto::BufferingSocket,2>& cor,T task) {
    auto running=macoro::make_blocking(std::move(task));u64 rounds=0;
    for(;;) {
        auto a=s[0].getOutbound(),b=s[1].getOutbound(),c=cor[0].getOutbound(),d=cor[1].getOutbound();
        if(!a||!b||!c||!d)throw std::runtime_error("Closed audit transport");
        if(a->empty()&&b->empty()&&c->empty()&&d->empty()) {
            if(!running.m_handle.promise().m_is_set) {
                std::cerr<<"Audit made no progress after "<<rounds<<" rounds"<<std::endl;
                std::_Exit(2);
            }
            break;
        }
        ++rounds;if(!a->empty())s[1].processInbound(*a);if(!b->empty())s[0].processInbound(*b);
        if(!c->empty())cor[1].processInbound(*c);
        if(!d->empty())cor[0].processInbound(*d);
    }
    auto r=running.get();std::apply([](auto&... q){(q.result(),...);},r);return rounds;
}
template<class S>void local(const Options& o,S sockets,S corSockets) {
    auto d=data(o);PRNG prng[2]={PRNG(oc::sysRandomSeed()),PRNG(oc::sysRandomSeed())};
    BinMatrix x[2]={d.x,BinMatrix(o.m,o.bits)},y[2]={d.y,BinMatrix(o.n,o.bits)};
    // Fresh random XOR shares, independent of the public synthetic seed.
    prng[0].get(x[1].data(),x[1].size());prng[0].get(y[1].data(),y[1].size());x[1].trim();y[1].trim();
    for(u64 i=0;i<x[0].size();++i)x[0](i)^=x[1](i);
    for(u64 i=0;i<y[0].size();++i)y[0](i)^=y[1](i);
    CorGenerator c[2];Protocol p[2];AdditivePerm out[2];Measurement t;
    auto sent=[&]{return sockets[0].bytesSent()+sockets[1].bytesSent()+corSockets[0].bytesSent()+corSockets[1].bytesSent();};
    const u64 before=sent();
    const auto start=Clock::now();
    for(int i=0;i<2;++i)c[i].init(corSockets[i].fork(),prng[i],i,o.concurrency,o.batch,false,o.noise);
    const auto circuitStart=Clock::now();
    for(int i=0;i<2;++i)p[i].init(o,c[i]);
    const auto off=Clock::now();
    for(auto& protocol:p)protocol.startRequests();
    // Fresh SPIN banks are constructed by CorGenerator::start inside the offline clock.
    auto prepare=macoro::when_all_ready(checked(c[0].start()),checked(c[1].start()),checked(p[0].prepare(sockets[0],prng[0])),checked(p[1].prepare(sockets[1],prng[1])));
    if constexpr(std::is_same_v<S,std::array<coproto::BufferingSocket,2>>)t.offRounds=auditDrive(sockets,corSockets,std::move(prepare));
    else {auto r=macoro::sync_wait(std::move(prepare));std::apply([](auto&... q){(q.result(),...);},r);}
    {auto r=macoro::sync_wait(macoro::when_all_ready(sockets[0].flush(),sockets[1].flush(),corSockets[0].flush(),corSockets[1].flush()));std::apply([](auto&... q){(q.result(),...);},r);}
    auto on=Clock::now();u64 prepared=sent();
    auto merge=macoro::when_all_ready(checked(p[0].merge(x[0],y[0],out[0],sockets[0],prng[0])),checked(p[1].merge(x[1],y[1],out[1],sockets[1],prng[1])));
    if constexpr(std::is_same_v<S,std::array<coproto::BufferingSocket,2>>)t.onRounds=auditDrive(sockets,corSockets,std::move(merge));
    else {auto r=macoro::sync_wait(std::move(merge));std::get<0>(r).result();std::get<1>(r).result();}
    {auto r=macoro::sync_wait(macoro::when_all_ready(sockets[0].flush(),sockets[1].flush(),corSockets[0].flush(),corSockets[1].flush()));std::apply([](auto&... q){(q.result(),...);},r);}
    auto end=Clock::now();t.setup=ms(circuitStart,off);t.generatorInit=ms(start,circuitStart);t.offline=t.generatorInit+ms(off,on);t.online=ms(on,end);t.offBytes=prepared-before;t.onBytes=sent()-prepared;
    verify(out[0],out[1],d);report(o,p[0],t);
}
#ifdef COPROTO_ENABLE_BOOST
macoro::task<coproto::Socket> connect(const Options& o,boost::asio::io_context& io,u64 offset) {
    auto colon=o.address.rfind(':');if(colon==std::string::npos)throw std::invalid_argument("Expected host:port");
    auto port=integer(o.address.substr(colon+1))+offset;if(port>65535)throw std::invalid_argument("Port overflow");
    auto address=o.address.substr(0,colon+1)+std::to_string(port);
    if(o.party==0)co_return co_await coproto::AsioAcceptor(address,io,1);
    else co_return co_await coproto::AsioConnect(address,io);
}
macoro::task<> network(const Options& o,boost::asio::io_context& io,const char*& phase,macoro::thread_pool& pool) {
    // All connections share the same tc-shaped interface and one io_context.
    // Separate streams prevent a not-yet-posted protocol receive from blocking
    // correlation messages needed to reach that receive. Harness control is
    // also isolated, so it cannot block either measured data stream.
    phase="connect";auto control=co_await connect(o,io,0);
    auto s=co_await connect(o,io,1);auto cor=co_await connect(o,io,2);
    std::vector<u64> cfg={o.m,o.n,o.bits,o.block,o.base,o.depth,o.batch,o.concurrency,o.seed,o.terminal,o.pivots,o.reserve,static_cast<u64>(o.noise)};
    cfg.push_back(o.poolThreads);
    cfg.push_back(o.observe);
    for(auto v:o.children)cfg.push_back(v);
    cfg.push_back(~u64(0));
    for(auto v:o.cubes)cfg.push_back(v);
    for(auto ch:o.method+"/"+o.leaf+"/"+o.pattern+"/"+o.shuffleSchedule)cfg.push_back(static_cast<unsigned char>(ch));
    std::vector<u64> peer(cfg.size());u64 length=cfg.size(),otherLength=0;
    co_await finish(control,control.send(coproto::copy(length)),control.recv(otherLength));if(length!=otherLength)throw std::runtime_error("Configuration length mismatch");
    co_await finish(control,control.send(coproto::copy(cfg)),control.recv(peer));if(cfg!=peer)throw std::runtime_error("Configuration mismatch");
    auto d=data(o);BinMatrix x(o.m,o.bits),y(o.n,o.bits);if(o.party==0)x=d.x;else y=d.y;
#ifdef __linux__
    if (observePhases) phase_probe::bind(s,cor,o.party);
#endif
    PRNG rng(oc::sysRandomSeed());CorGenerator c;Protocol p;AdditivePerm out,other;Measurement t;
    auto sent=[&]{return s.bytesSent()+cor.bytesSent();};
    u64 before=sent();
    const auto start=phaseTime("before_generator_init");
    if (o.poolThreads) {
        pool.create_threads(o.poolThreads);
        control.setExecutor(pool);
        s.setExecutor(pool);
        cor.setExecutor(pool);
    }
    c.init(cor.fork(),rng,o.party,o.concurrency,o.batch,false,o.noise);
    if (o.poolThreads) c.mGenState->mPool=&pool;
    const auto circuitStart=phaseTime("after_generator_init");
    p.init(o,c);
    phase="preprocessing";const auto off=phaseTime("offline_boundary");
    p.startRequests();
    if (o.poolThreads) {
        co_await finish(s,c.start() | macoro::start_on(pool),p.prepare(s,rng) | macoro::start_on(pool));
    } else {
        co_await finish(s,c.start(),p.prepare(s,rng));
    }
    co_await cor.flush();
    auto offEnd=phaseTime("after_correlation_flush");t.offBytes=sent()-before;
    phase="offline barrier";u64 barrier=1,peerBarrier=0;
    co_await finish(control,control.send(coproto::copy(barrier)),control.recv(peerBarrier));if(peerBarrier!=barrier)throw std::runtime_error("Barrier mismatch");
    phase="online";auto on=phaseTime("online_begin");before=sent();co_await finish(s,p.merge(x,y,out,s,rng));co_await cor.flush();auto end=phaseTime("online_end");t.onBytes=sent()-before;
    t.setup=ms(circuitStart,off);t.generatorInit=ms(start,circuitStart);t.offline=t.generatorInit+ms(off,offEnd);t.online=ms(on,end);
    phase="verification";barrier=2;co_await finish(control,control.send(coproto::copy(barrier)),control.recv(peerBarrier));if(peerBarrier!=barrier)throw std::runtime_error("Barrier mismatch");
    other.mShare.resize(out.size());co_await finish(control,control.send(coproto::copy(out.mShare)),control.recv(other.mShare));verify(out,other,d);report(o,p,t);phase="complete";
}
#endif
}
void secJoin::Merge_benchmark(const oc::CLP& cmd) {
    auto o=parse(cmd);
    if (o.help) {
        std::cout << "secJoinfrontend -bench -merge --method logstar|median|cube|sqrt|batcher|quick\n"
            << "  --m N --n N [--bits 32] [--block 4] [--noise stationary|regular]\n"
            << "  [--party 0|1 --address 127.0.0.1:12123 --pool-threads 2]\n"
            << "  [--audit-rounds] [--observe-phases] [--shuffle-schedule streaming|pipelined]\n";
        return;
    }
    observePhases=o.observe;
    if(o.party<0) {if(o.audit)local(o,std::array<coproto::BufferingSocket,2>{},std::array<coproto::BufferingSocket,2>{});else local(o,coproto::LocalAsyncSocket::makePair(),coproto::LocalAsyncSocket::makePair());}
    else {
#ifdef COPROTO_ENABLE_BOOST
        // Keep Asio alive while pooled work can post new I/O callbacks.
        boost::asio::io_context io;
        auto ioWork=boost::asio::make_work_guard(io);
        macoro::thread_pool pool;
        auto poolWork=pool.make_work();
        const char* phase="startup";
        auto run=[&]() -> macoro::task<> {
            try { co_await network(o,io,phase,pool); }
            catch(...) { ioWork.reset(); throw; }
            ioWork.reset();
        };
        auto running=macoro::make_blocking(run());
        io.run();
        running.get();
#else
        throw std::runtime_error("TCP support requires Boost");
#endif
    }
    return;
}
