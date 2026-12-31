#include "tests/UnitTests.h"
#include "cryptoTools/Common/CLP.h"
#include "benchmark.h"
#include "secure-join/Defines.h"
#include "coproto/Proto/SessionID.h"
#include "macoro/task.h"
#include "macoro/sync_wait.h"
#include "macoro/when_all.h"
#include "coproto/Socket/AsioSocket.h"
#include "cryptoTools/Common/Timer.h"
#include "tests_cryptoTools/UnitTests.h"

namespace secJoin
{
    void buildMod3Table2();
    void buildMod3Table4();
}
using namespace secJoin;

int main(int argc, char** argv)
try
{
    oc::CLP clp(argc, argv);

    if (!clp.isSet("bench") && clp.isSet(std::vector<std::string>{"h", "help", "-help"}))
    {
        std::cout << "secJoinfrontend -u [test names] | -list\n"
            << "secJoinfrontend -bench -logstar|-pimedian|-rootmerge|-shuffledquicksort [options]\n"
            << "secJoinfrontend -bench -merge --method logstar|median|cube|sqrt|batcher|quick [options]\n"
            << "secJoinfrontend -bench -comparison-counts --method logstar|median --n N\n"
            << "Existing benchmarks: -bench -join|-radix|-CorGen|-OT|-f4|-AltMod|-AltModPerm\n"
            << "Use a benchmark's --help for its options.\n";
        return 0;
    }

    if (clp.isSet("bench"))
    {
        if (clp.isSet("logstar")) { LogStar_benchmark(clp); return 0; }
        if (clp.isSet("rootmerge")) { RootMerge_benchmark(clp); return 0; }
        if (clp.isSet("pimedian")) { PiMedian_benchmark(clp); return 0; }
        if (clp.isSet("shuffledquicksort")) { QuickSort_benchmark(clp); return 0; }
        if (clp.isSet("merge")) { Merge_benchmark(clp); return 0; }
        if (clp.isSet("comparison-counts")) { ComparisonCounts_benchmark(clp); return 0; }

        if (clp.isSet("CorGen"))
        {
            CorGen_benchmark(clp);
        }
        if (clp.isSet("OT"))
        {
            OT_benchmark(clp);
        }
        if (clp.isSet("f4"))
        {
            F4_benchmark(clp);
        }
        if (clp.isSet("join"))
        {
            OmJoin_benchmark(clp);
        }
        if (clp.isSet("AltMod"))
        {
            AltMod_benchmark(clp);
        }
        if (clp.isSet("AltModPerm"))
        {
            AltModPerm_benchmark(clp);
        }
        if (clp.isSet("PprfPerm"))
        {
            PprfPerm_benchmark(clp);
        }
        if (clp.isSet("radix"))
        {
            Radix_benchmark(clp);
        }
        if (clp.isSet("bmult"))
        {
            AltMod_compressB_benchmark(clp);
        }
        if (clp.isSet("amult"))
        {
            AltMod_expandA_benchmark(clp);
        }
        if (clp.isSet("encodex"))
        {
            AltMod_encodeX_benchmark(clp);
        }
        if (clp.isSet("transpose"))
        {
            transpose_benchmark(clp);
        }
        if (clp.isSet("mod3"))
        {
            AltMod_sampleMod3_benchmark(clp);
        }
        return 0;
    }

    if (!clp.isSet("u")) clp.set("u");
    oc::TestCollection tests;
    if(clp.isSet("cryptoTools"))
    {
        tests = tests_cryptoTools::Tests;
    }

    tests += secJoin_Tests::Tests;
    return tests.runIf(clp) == oc::TestCollection::Result::failed ? 1 : 0;
}

catch (const std::exception& error)
{
    std::cerr << error.what() << std::endl;
    return 1;
}
