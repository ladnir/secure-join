#include "benchmark.h"
#include "secure-join/Sort/RootMerge.h"
#include "coproto/Socket/LocalAsyncSock.h"
#include "coproto/Socket/AsioSocket.h"
#include "macoro/sync_wait.h"
#include "macoro/when_all.h"
#include <algorithm>
#include <array>
#include <chrono>
#include <iomanip>
#include <iostream>
#include <numeric>
#include <random>
#include <stdexcept>
#include <string>
#include <tuple>
#ifdef __linux__
#include <sys/resource.h>
#endif

namespace
{
    using namespace secJoin;
    using Clock=std::chrono::steady_clock;
    const std::array<std::string,7> patterns={"random","equal","disjoint","reverse-disjoint","interleaved","max","duplicates"};
    const std::array<std::string,3> methods={"cube","sqrt","batcher"};
    struct Options
    {
        u64 m=0,n=1024,bits=32,block=0,batch=1<<20,concurrency=2;
        std::string method="cube",pattern="random",seed="1",address="127.0.0.1:12123";
        int party=-1;
        bool plan=false,help=false;
    };
    u64 number(const std::string& s)
    {
        if(s.empty()||s[0]=='-')throw std::invalid_argument("Expected a nonnegative integer");
        std::size_t end=0;auto v=std::stoull(s,&end);
        if(end!=s.size())throw std::invalid_argument("Invalid integer: "+s);
        return v;
    }
    u64 root(u64 n,u64 degree)
    {
        u64 result=1;
        for(;;++result)
        {u64 p=1;for(u64 j=0;j<degree;++j)p*=result;if(p>=n)return result;}
    }
    u64 seed(const std::string& s)
    {u64 h=14695981039346656037ull;for(unsigned char c:s){h^=c;h*=1099511628211ull;}return h;}
    RootMergeKind kind(const Options& o)
    {return o.method=="cube"?RootMergeKind::CubeRoot:o.method=="sqrt"?RootMergeKind::SquareRoot:RootMergeKind::Batcher;}
    std::string quote(const std::string& s)
    {std::string out="\"";for(char c:s){if(c=='\\'||c=='\"')out+='\\';if(static_cast<unsigned char>(c)<32)throw std::invalid_argument("Control character in argument");out+=c;}return out+'\"';}
    Options parse(const oc::CLP& cmd)
    {
        Options o;
        for (const auto& [key, values] : cmd.mKeyValues)
        {
            if (key == "bench" || key == "rootmerge") continue;
            const std::string arg = "--" + (key.starts_with("-") ? key.substr(1) : key);
            if(arg=="--plan"){o.plan=true;continue;}
            if(arg=="--help"||arg=="--h"){o.help=true;continue;}
            if (values.size() != 1)throw std::invalid_argument("Missing value for "+arg);
            const auto& v = values.front();
            if(arg=="--n")o.n=number(v);else if(arg=="--m")o.m=number(v);
            else if(arg=="--bits")o.bits=number(v);else if(arg=="--block")o.block=number(v);
            else if(arg=="--batch-size")o.batch=number(v);else if(arg=="--concurrency")o.concurrency=number(v);
            else if(arg=="--method")o.method=v;else if(arg=="--pattern")o.pattern=v;
            else if(arg=="--seed")o.seed=v;else if(arg=="--address")o.address=v;
            else if(arg=="--party"){if(v!="0"&&v!="1")throw std::invalid_argument("party must be 0 or 1");o.party=v=="1";}
            else throw std::invalid_argument("Unknown option: "+arg);
        }
        if(!o.n||o.n>=(u64(1)<<28)||!o.bits||o.bits>64)throw std::invalid_argument("Require 1 <= n < 2^28 and 1 <= bits <= 64");
        if(std::find(methods.begin(),methods.end(),o.method)==methods.end())throw std::invalid_argument("method: cube, sqrt, batcher");
        if(std::find(patterns.begin(),patterns.end(),o.pattern)==patterns.end())throw std::invalid_argument("Unknown input pattern");
        if(!o.m)
        {if(o.method=="batcher")throw std::invalid_argument("Batcher requires explicit --m for a matched comparison");o.m=root(o.n,o.method=="cube"?3:2);}
        if(o.m>o.n)throw std::invalid_argument("Require m <= n");
        if(o.batch<1024||o.batch>(u64(1)<<26)||(o.batch&(o.batch-1))||!o.concurrency||o.concurrency>1024)
            throw std::invalid_argument("Invalid correlation batch or concurrency");
        return o;
    }
    template<class... T>void complete(T&&... tasks)
    {
        auto result=macoro::sync_wait(macoro::when_all_ready(std::forward<T>(tasks)...));
        std::apply([](auto&... r){(r.result(),...);},result);
    }

    struct Data{std::vector<u64>x,y;std::vector<u32>expected;};
    Data dataset(const Options& o)
    {
        Data d;d.x.resize(o.m);d.y.resize(o.n);std::mt19937_64 rng(seed(o.seed));
        auto mask=o.bits==64?~u64(0):(u64(1)<<o.bits)-1;
        for(u64 side=0;side<2;++side)
        {
            auto& run=side?d.y:d.x;
            for(u64 i=0;i<run.size();++i)
            {
                if(o.pattern=="equal")run[i]=mask/2;
                else if(o.pattern=="max")run[i]=mask;
                else if(o.pattern=="duplicates")run[i]=rng()%std::min<u64>(8,o.bits==64?8:mask+1);
                else if(o.pattern=="interleaved")run[i]=(2*i+side)&mask;
                else if(o.pattern=="disjoint"||o.pattern=="reverse-disjoint")
                {auto split=u64(1)<<(o.bits-1);run[i]=(rng()&(split-1))|((side^(o.pattern=="reverse-disjoint"))?split:0);}
                else run[i]=rng()&mask;
            }
            std::sort(run.begin(),run.end());
        }
        u64 i=0,j=0;
        while(i<o.m||j<o.n)
            if(j==o.n||(i<o.m&&d.x[i]<=d.y[j]))d.expected.push_back(i++);
            else d.expected.push_back(o.m+j++);
        return d;
    }
    BinMatrix encode(const std::vector<u64>& data,u64 bits)
    {BinMatrix out(data.size(),bits);for(u64 i=0;i<data.size();++i)for(u64 j=0;j<out.bytesPerEntry();++j)out(i,j)=data[i]>>(8*j);return out;}
    void verify(const AdditivePerm& a,const AdditivePerm& b,const std::vector<u32>& expected)
    {
        if(a.size()!=expected.size()||b.size()!=expected.size())throw std::runtime_error("Wrong output size");
        for(u64 i=0;i<a.size();++i)if((a.mShare[i]^b.mShare[i])!=expected[i])
            throw std::runtime_error("Stable output mismatch at "+std::to_string(i)+": got "+std::to_string(a.mShare[i]^b.mShare[i])+", expected "+std::to_string(expected[i]));
    }
    struct Counters{u64 sent=0,received=0;};
    Counters count(coproto::Socket& s){return {s.bytesSent(),s.bytesReceived()};}
    Counters difference(Counters a,Counters b){return {a.sent-b.sent,a.received-b.received};}
    double elapsed(Clock::time_point a,Clock::time_point b){return std::chrono::duration<double,std::milli>(b-a).count();}
    struct Measurement{double setup=0,offline=0,online=0,wall=0;Counters off[2],on[2];};
    void schedule(const Options& o,const RootMerge& p,const CorGenerator* cor=nullptr)
    {
        std::cout<<",\"implementation_version\":4,\"method\":"<<quote(o.method)<<",\"m\":"<<o.m<<",\"n\":"<<o.n
            <<",\"key_bits\":"<<o.bits<<",\"block_size\":"<<p.blockSize()<<",\"batch_size\":"<<o.batch
            <<",\"concurrency\":"<<o.concurrency<<",\"comparisons\":"<<p.comparisons()
            <<",\"online_gmw_ands_padded\":"<<p.paddedAnds()<<",\"online_gmw_rounds_partial\":"<<p.gmwRounds()
            <<",\"online_round_bound\":"<<p.onlineRoundBound()<<",\"rank_adder_residues\":"<<p.rankAdderResidues();
        if(cor)
        {
            auto& g=*cor->mGenState;
            std::cout<<",\"offline_requests_per_party\":{\"binary_ole\":"<<g.mNumOle
                <<",\"random_ot\":"<<g.mNumOt<<",\"f4_bit_ot\":"<<g.mNumF4BitOt
                <<",\"trit_ot\":"<<g.mNumTritOt<<",\"batches\":"<<g.mBatches.size()<<'}';
        }
    }
    void report(const Options& o,const RootMerge& p,const Measurement& t)
    {
        std::cout<<std::fixed<<std::setprecision(3)<<"{\"type\":\"benchmark\",\"protocol\":\"asymmetric_merge\"";
        schedule(o,p);
        std::cout<<",\"transport\":"<<quote(o.party<0?"local_async":"tcp")<<",\"party\":"<<o.party
            <<",\"real_crypto\":true,\"verified\":true,\"public_synthetic_inputs\":true"
            <<",\"pattern\":"<<quote(o.pattern)<<",\"public_seed\":"<<quote(o.seed)
            <<",\"setup_ms\":"<<t.setup<<",\"offline_ms\":"<<t.offline
            <<",\"online_ms\":"<<t.online<<",\"wall_ms\":"<<t.wall;
#ifdef __linux__
        rusage usage{};if(!getrusage(RUSAGE_SELF,&usage))std::cout<<",\"peak_rss_kib\":"<<usage.ru_maxrss;
#endif
        u64 off=0,on=0;
        for(int party=o.party<0?0:o.party;party<(o.party<0?2:o.party+1);++party)
        {
            std::cout<<",\"offline_p"<<party<<"_sent_bytes\":"<<t.off[party].sent
                <<",\"offline_p"<<party<<"_received_bytes\":"<<t.off[party].received
                <<",\"online_p"<<party<<"_sent_bytes\":"<<t.on[party].sent
                <<",\"online_p"<<party<<"_received_bytes\":"<<t.on[party].received;
            off+=t.off[party].sent;on+=t.on[party].sent;
        }
        if(o.party<0)std::cout<<",\"offline_total_sent_bytes\":"<<off<<",\"online_total_sent_bytes\":"<<on;
        std::cout<<",\"stages\":[";bool first=true;
        for(auto& s:p.stages())
        {
            if(!first)std::cout<<',';
            first=false;
            std::cout<<"{\"name\":"<<quote(s.name)<<",\"gmw_ands_padded\":"<<s.paddedAnds
                <<",\"gmw_rounds_partial\":"<<s.gmwRounds<<",\"sent_bytes\":"<<s.sentBytes
                <<",\"received_bytes\":"<<s.receivedBytes<<",\"milliseconds\":"<<s.milliseconds<<'}';
        }
        std::cout<<"]}"<<std::endl;
    }
    void execute(const Options& o,const BinMatrix& plainX,const BinMatrix& plainY,
        const std::vector<u32>& expected)
    {
        auto sockets=coproto::LocalAsyncSocket::makePair();
        PRNG prng[2]={PRNG(oc::sysRandomSeed()),PRNG(oc::sysRandomSeed())};
        BinMatrix x[2],y[2];x[0]=plainX;x[1].resize(o.m,o.bits);y[0].resize(o.n,o.bits);y[1]=plainY;
        {
            prng[0].get(x[1].data(),x[1].size());prng[0].get(y[0].data(),y[0].size());x[1].trim();y[0].trim();
            for(u64 i=0;i<plainX.size();++i)x[0](i)=plainX(i)^x[1](i);
            for(u64 i=0;i<plainY.size();++i)y[1](i)=plainY(i)^y[0](i);
        }
        CorGenerator cor[2];RootMerge p[2]={RootMerge(kind(o)),RootMerge(kind(o))};AdditivePerm output[2];Measurement t;
        auto start=Clock::now();
        for(u64 party=0;party<2;++party)
        {cor[party].init(sockets[party].fork(),prng[party],party,o.concurrency,o.batch,false);p[party].init(o.m,o.n,o.bits,cor[party],o.block);p[party].preprocess();}
        auto offline=Clock::now();Counters before[2]={count(sockets[0]),count(sockets[1])};
        complete(cor[0].start(),cor[1].start(),p[0].prepare(sockets[0],prng[0]),p[1].prepare(sockets[1],prng[1]));
        complete(sockets[0].flush(),sockets[1].flush());
        auto online=Clock::now();Counters ready[2]={count(sockets[0]),count(sockets[1])};

        complete(p[0].merge(x[0],y[0],output[0],sockets[0],prng[0]),p[1].merge(x[1],y[1],output[1],sockets[1],prng[1]));
        complete(sockets[0].flush(),sockets[1].flush());auto end=Clock::now();
        for(u64 party=0;party<2;++party){t.off[party]=difference(ready[party],before[party]);t.on[party]=difference(count(sockets[party]),ready[party]);}
        t.setup=elapsed(start,offline);t.offline=elapsed(offline,online);t.online=elapsed(online,end);t.wall=elapsed(start,end);
        verify(output[0],output[1],expected);

        report(o,p[0],t);
    }
    void local(const Options& o)
    {
        auto data=dataset(o);
        execute(o,encode(data.x,o.bits),encode(data.y,o.bits),data.expected);
    }

    void network(const Options& o)
    {
#ifdef COPROTO_ENABLE_BOOST
        auto data=dataset(o);auto socket=coproto::asioConnect(o.address,o.party==0);
        std::array<u64,12> config={0x524f4f540004ull,o.m,o.n,o.bits,o.block,o.batch,o.concurrency,
            u64(kind(o)),u64(std::find(patterns.begin(),patterns.end(),o.pattern)-patterns.begin()),seed(o.seed),0,u64(o.party)},peer{};
        complete(socket.send(coproto::copy(config)),socket.recv(peer));peer.back()^=1;
        if(config!=peer)throw std::runtime_error("Public configurations differ");
        BinMatrix x(o.m,o.bits),y(o.n,o.bits);if(!o.party)x=encode(data.x,o.bits);else y=encode(data.y,o.bits);
        PRNG prng(oc::sysRandomSeed());CorGenerator cor;RootMerge p(kind(o));AdditivePerm out,other;Measurement t;
        auto start=Clock::now();cor.init(socket.fork(),prng,o.party,o.concurrency,o.batch,false);
        p.init(o.m,o.n,o.bits,cor,o.block);p.preprocess();auto offline=Clock::now();auto before=count(socket);
        complete(cor.start(),p.prepare(socket,prng));complete(socket.flush());auto offlineEnd=Clock::now();auto prepared=count(socket);
        std::array<u64,1> barrier={1},peerBarrier{};
        complete(socket.send(coproto::copy(barrier)),socket.recv(peerBarrier));complete(socket.flush());
        if(barrier!=peerBarrier)throw std::runtime_error("Offline synchronization failed");
        auto online=Clock::now();auto ready=count(socket);
        complete(p.merge(x,y,out,socket,prng));complete(socket.flush());auto end=Clock::now();
        t.off[o.party]=difference(prepared,before);t.on[o.party]=difference(count(socket),ready);
        t.setup=elapsed(start,offline);t.offline=elapsed(offline,offlineEnd);t.online=elapsed(online,end);t.wall=elapsed(start,end);
        // Intentional output opening for the synthetic benchmark oracle, outside all phase measurements.
        barrier[0]=2;complete(socket.send(coproto::copy(barrier)),socket.recv(peerBarrier));
        if(barrier!=peerBarrier)throw std::runtime_error("Online synchronization failed");
        other.mShare.resize(out.size());complete(socket.send(coproto::copy(out.mShare)),socket.recv(other.mShare));complete(socket.flush());
        verify(out,other,data.expected);report(o,p,t);
#else
        throw std::runtime_error("TCP support requires Boost");
#endif
    }

}
void secJoin::RootMerge_benchmark(const oc::CLP& cmd)
{
    auto o=parse(cmd);
    if(o.help)
    {
        std::cout<<"secJoinfrontend -bench -rootmerge --method cube|sqrt|batcher --n LONG [--m SHORT] [--block POWER_OF_TWO]\n"
            <<"  [--bits 32] [--batch-size 1048576] [--concurrency 2] [--seed 1]\n"
            <<"  [--pattern random|equal|disjoint|reverse-disjoint|interleaved|max|duplicates]\n"
            <<"  [--party 0|1 --address 127.0.0.1:12123] [--plan]\n"
            <<"Default short length: ceil(cuberoot(n)) or ceil(sqrt(n)); Batcher requires --m.\n"
            <<"Both parties execute on one thread locally; TCP uses separate processes.\n"
            <<"Public synthetic inputs; fresh private OS randomness; output opening is outside timings.\n";
    }
    else if(o.plan)
    {
        auto sockets=coproto::LocalAsyncSocket::makePair();PRNG prng(oc::sysRandomSeed());CorGenerator cor;RootMerge p(kind(o));
        cor.init(sockets[0].fork(),prng,0,o.concurrency,o.batch,false);p.init(o.m,o.n,o.bits,cor,o.block);
        std::cout<<"{\"type\":\"public_schedule\"";schedule(o,p,&cor);std::cout<<"}"<<std::endl;
    }
    else if(o.party<0)local(o);else network(o);
    return;
}
