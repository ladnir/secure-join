#include "Merge_Tests.h"
#include "secure-join/Sort/PiMedian.h"
#include "coproto/Socket/LocalAsyncSock.h"
#include "macoro/sync_wait.h"
#include "macoro/when_all.h"
#include <algorithm>
#include <array>
#include <numeric>
#include <random>
#include <stdexcept>
#include <string>
#include <tuple>

namespace
{
    using namespace secJoin;
    const std::array<std::string,7> patterns={"random","equal","disjoint","reverse-disjoint","interleaved","max","duplicates"};
    const std::array<std::string,3> methods={"allpairs","batcher","bitonic"};
    struct Options
    {
        u64 m=0,n=1024,bits=32,base=16,maxDepth=2,batch=1<<20,concurrency=2;
        std::vector<u64> children,cubes;
        u64 maxRows=u64(1)<<28;
        std::string method="batcher",pattern="random",seed="1";
        bool plan=false,fullIndex=false;
    };

    PiMedianOptions parameters(const Options& o)
    {
        PiMedianOptions p;p.baseCase=o.base;p.maxDepth=o.maxDepth;p.childSizes=o.children;p.cubeBlocks=o.cubes;p.maxExpandedRows=o.maxRows;
        p.leaf=o.method=="allpairs"?PiMedianLeaf::AllPairs:o.method=="bitonic"?PiMedianLeaf::Bitonic:PiMedianLeaf::Batcher;
        p.fullIndexComparisons=o.fullIndex;return p;
    }
    u64 seed(const std::string& s)
    {u64 h=14695981039346656037ull;for(unsigned char c:s){h^=c;h*=1099511628211ull;}return h;}

    template<class... T>void complete(T&&... tasks)
    {
        auto result=macoro::sync_wait(macoro::when_all_ready(std::forward<T>(tasks)...));
        std::apply([](auto&... r){(r.result(),...);},result);
    }
    template<class F>void rejects(F action)
    {try{action();}catch(const std::exception&){return;}throw std::runtime_error("Expected rejection");}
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

    void execute(const Options& o,const BinMatrix& plainX,const BinMatrix& plainY,
        const std::vector<u32>& expected,bool randomShares)
    {
        auto sockets=coproto::LocalAsyncSocket::makePair();
        PRNG prng[2]={PRNG(oc::sysRandomSeed()),PRNG(oc::sysRandomSeed())};
        BinMatrix x[2],y[2];x[0]=plainX;x[1].resize(o.m,o.bits);y[0].resize(o.n,o.bits);y[1]=plainY;
        if(randomShares)
        {
            prng[0].get(x[1].data(),x[1].size());prng[0].get(y[0].data(),y[0].size());x[1].trim();y[0].trim();
            for(u64 i=0;i<plainX.size();++i)x[0](i)=plainX(i)^x[1](i);
            for(u64 i=0;i<plainY.size();++i)y[1](i)=plainY(i)^y[0](i);
        }
        CorGenerator cor[2];PiMedian p[2];AdditivePerm output[2];
        for(u64 party=0;party<2;++party)
        {cor[party].init(sockets[party].fork(),prng[party],party,o.concurrency,o.batch,false);p[party].init(o.n,o.bits,cor[party],parameters(o));p[party].preprocess();}
        complete(cor[0].start(),cor[1].start(),p[0].prepare(sockets[0],prng[0]),p[1].prepare(sockets[1],prng[1]));
        complete(sockets[0].flush(),sockets[1].flush());
        const auto beforeOnline=sockets[0].bytesSent()+sockets[1].bytesSent();
        if(randomShares)
        {
            BinMatrix bad(o.m+1,o.bits);
            rejects([&]{complete(p[0].merge(bad,y[0],output[0],sockets[0],prng[0]));});
        }
        complete(p[0].merge(x[0],y[0],output[0],sockets[0],prng[0]),p[1].merge(x[1],y[1],output[1],sockets[1],prng[1]));
        complete(sockets[0].flush(),sockets[1].flush());
        verify(output[0],output[1],expected);
        if(randomShares)
        {
            rejects([&]{complete(p[0].merge(x[0],y[0],output[0],sockets[0],prng[0]));});
            rejects([&]{complete(p[0].prepare(sockets[0],prng[0]));});
            rejects([&]{p[0].preprocess();});rejects([&]{p[0].init(o.n,o.bits,cor[0],parameters(o));});
        }
        if(sockets[0].bytesSent()+sockets[1].bytesSent()-beforeOnline<p[0].onlinePayloadBytes())throw std::runtime_error("Payload estimate exceeds measured bytes");
    }
    void local(const Options& o,bool randomShares=false)
    {
        auto data=dataset(o);
        execute(o,encode(data.x,o.bits),encode(data.y,o.bits),data.expected,randomShares);
    }
    void wide(const Options& o)
    {
        // Exercise every input bit, including comparisons decided above bit 64.
        std::mt19937_64 rng(seed(o.seed));
        std::vector<std::vector<u8>> x(o.m),y(o.n);
        auto less=[](const auto& a,const auto& b)
        {return std::lexicographical_compare(a.rbegin(),a.rend(),b.rbegin(),b.rend());};
        for(auto* run:{&x,&y})
        {
            for(auto& key:*run)
            {
                key.resize((o.bits+7)/8);for(auto& byte:key)byte=rng();
                if(o.bits%8)key.back()&=(1u<<(o.bits%8))-1;
            }
            run->back()=run->front();std::sort(run->begin(),run->end(),less);
        }
        y[0]=x[0];std::sort(y.begin(),y.end(),less);
        BinMatrix a(o.m,o.bits),b(o.n,o.bits);
        for(u64 i=0;i<o.m;++i)std::copy(x[i].begin(),x[i].end(),a[i].begin());
        for(u64 i=0;i<o.n;++i)std::copy(y[i].begin(),y[i].end(),b[i].begin());
        std::vector<u32> expected;u64 i=0,j=0;
        while(i<o.m||j<o.n)
            if(j==o.n||(i<o.m&&!less(y[j],x[i])))expected.push_back(i++);
            else expected.push_back(o.m+j++);
        execute(o,a,b,expected,true);
    }

    void selfTest()
    {
        {
            auto sockets=coproto::LocalAsyncSocket::makePair();PRNG prng(oc::sysRandomSeed());CorGenerator cor,mock;
            cor.init(sockets[0].fork(),prng,0,2,1<<14,false);mock.init(sockets[0].fork(),prng,0,2,1<<14,true);
            rejects([&]{PiMedian p;p.init(16,32,mock);});cor.mGenState->mDebug=true;
            rejects([&]{PiMedian p;p.init(16,32,cor);});cor.mGenState->mDebug=false;
            rejects([&]{PiMedian p;p.init(0,32,cor);});rejects([&]{PiMedian p;p.init(16,0,cor);});
            rejects([&]{PiMedian p;p.init(16,257,cor);});
            for(int which=0;which<7;++which)
            {
                PiMedianOptions p;
                if(which==0)p.baseCase=3;else if(which==1)p.childSizes={3};else if(which==2)p.childSizes={64};
                else if(which==3)p.cubeBlocks={3};else if(which==4)p.cubeBlocks={128};
                else if(which==5)p.maxExpandedRows=16;else p.childSizes={8,4};
                auto before=cor.mGenState->mNumOle;
                rejects([&]{PiMedian protocol;protocol.init(64,32,cor,p);});
                if(before!=cor.mGenState->mNumOle)throw std::runtime_error("Invalid schedule registered requests");
            }
        }
        u64 count=0;
        for(auto method:methods)for(auto pattern:patterns)for(u64 n:{1,3,8,17,32,65,128})
        {
            Options o;o.method=method;o.pattern=pattern;o.m=o.n=n;o.base=8;o.maxDepth=0;o.batch=1<<14;
            o.bits=std::array<u64,4>{1,7,32,64}[count%4];o.fullIndex=count%3==0;local(o,true);++count;
        }
        for(auto method:methods)for(auto pattern:{"equal","duplicates","reverse-disjoint","random"})
            for(auto block:{1,4,64})
        {
            Options o;o.method=method;o.pattern=pattern;o.m=o.n=64;o.base=4;o.maxDepth=0;o.children={16,4};o.cubes={u64(block),16};
            o.bits=32;o.batch=1<<14;local(o,true);++count;
        }
        for(auto method:methods)for(auto bits:{65,127,256})
        {Options o;o.method=method;o.pattern="wide_random";o.m=o.n=33;o.base=8;o.maxDepth=0;o.bits=bits;o.batch=1<<14;wide(o);++count;}
        for(auto pattern:{"equal","duplicates","interleaved","reverse-disjoint"})
        {
            Options o;o.method="allpairs";o.pattern=pattern;o.m=o.n=1024;o.base=8;o.maxDepth=0;o.bits=32;o.batch=1<<16;
            local(o,true);++count;
        }
        // One-element leaves, explicit automatic overrides, and the unpacked
        // fallback for a large all-pairs leaf with only one SIMD instance.
        for(auto method:methods)for(int variant=0;variant<4;++variant)
        {
            Options o;o.method=method;o.pattern="duplicates";o.m=o.n=variant==3?65:16;
            o.base=variant==3?128:1;o.maxDepth=0;o.batch=1<<14;o.bits=32;
            if(variant==0)o.children={1};else if(variant==1)o.children={8,4,2,1};
            else if(variant==2){o.children={0,0};o.cubes={0,0};o.base=2;}
            local(o,true);++count;
        }
        // Exercise the largest packed leaf circuit without a scaling run.
        {Options o;o.method="allpairs";o.pattern="duplicates";o.m=o.n=4096;o.base=64;o.children={64};o.cubes={8};
         o.bits=1;o.batch=1<<16;local(o,true);++count;}
        // Practical two-level default, including its larger Batcher leaves.
        for(auto pattern:{"random","duplicates","reverse-disjoint"})
        {Options o;o.m=o.n=1024;o.pattern=pattern;o.batch=1<<16;local(o,true);++count;}
    }

}

namespace secJoin_Tests
{
    void PiMedian_Test() { selfTest(); }
}
