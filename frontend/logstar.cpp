#include "benchmark.h"
#include "secure-join/Sort/PiLogStar.h"
#include "secure-join/Sort/BatcherMerge.h"
#include "coproto/Socket/LocalAsyncSock.h"
#include "coproto/Socket/AsioSocket.h"
#include "macoro/sync_wait.h"
#include "macoro/when_all.h"
#include <algorithm>
#include <array>
#include <chrono>
#include <iomanip>
#include <iostream>
#include <limits>
#include <numeric>
#include <random>
#include <stdexcept>
#include <string>
#include <tuple>
#include <vector>
#ifdef __linux__
#include <sys/resource.h>
#endif

namespace
{
    using namespace secJoin;
    using Clock = std::chrono::steady_clock;

    struct Options
    {
        u64 n = 1024, bits = 32, base = 16, block = 0;
        u64 batchSize = 262144, concurrency = 2;
        int party = -1;
        std::string address = "127.0.0.1:12123", pattern = "random", seed = "1";
        bool help = false, packed = true, plan = false, optimized = true;
        bool pipelineShuffleCorrections = true;

        PiLogStarOptions protocolOptions() const
        {
            return { base, block, packed, optimized, pipelineShuffleCorrections };
        }

        const char* shuffleSchedule() const
        {
            return pipelineShuffleCorrections ? "pipelined" : "streaming";
        }
    };

    const std::array<std::string, 6> patterns = {
        "random", "equal", "disjoint", "interleaved", "max", "duplicates"
    };

    u64 number(const std::string& value)
    {
        if (value.empty() || value[0] == '-')
            throw std::invalid_argument("Expected a nonnegative integer: " + value);
        std::size_t consumed = 0;
        const auto result = std::stoull(value, &consumed, 10);
        if (consumed != value.size())
            throw std::invalid_argument("Invalid integer: " + value);
        return result;
    }

    Options parse(const oc::CLP& cmd)
    {
        Options o;
        for (const auto& [key, values] : cmd.mKeyValues)
        {
            if (key == "bench" || key == "logstar") continue;
            const std::string option = "--" + (key.starts_with("-") ? key.substr(1) : key);
            if (option == "--help" || option == "--h") { o.help = true; continue; }
            if (option == "--plan") { o.plan = true; continue; }
            if (values.size() != 1) throw std::invalid_argument("Missing value for " + option);
            const auto& value = values.front();
            if (option == "--n") o.n = number(value);
            else if (option == "--bits") o.bits = number(value);
            else if (option == "--base") o.base = number(value);
            else if (option == "--block") o.block = number(value);
            else if (option == "--packed") { if (value != "0" && value != "1") throw std::invalid_argument("--packed must be 0 or 1"); o.packed = value == "1"; }
            else if (option == "--optimized") { if (value != "0" && value != "1") throw std::invalid_argument("--optimized must be 0 or 1"); o.optimized = value == "1"; }
            else if (option == "--shuffle-schedule")
            {
                if (value != "streaming" && value != "pipelined")
                    throw std::invalid_argument("--shuffle-schedule must be streaming or pipelined");
                o.pipelineShuffleCorrections = value == "pipelined";
            }
            else if (option == "--batch-size") o.batchSize = number(value);
            else if (option == "--concurrency") o.concurrency = number(value);
            else if (option == "--party")
            {
                if (value != "0" && value != "1") throw std::invalid_argument("--party must be 0 or 1");
                o.party = value == "0" ? 0 : 1;
            }
            else if (option == "--address") o.address = value;
            else if (option == "--pattern") o.pattern = value;
            else if (option == "--seed") o.seed = value;
            else throw std::invalid_argument("Unknown option: " + option);
        }
        if (!o.n || o.n > (u64(1) << 28)) throw std::invalid_argument("--n must be between 1 and 2^28");
        if (!o.bits || o.bits > 64) throw std::invalid_argument("Synthetic benchmark --bits must be between 1 and 64");
        if (o.batchSize < (1ull << 10) || o.batchSize > (1ull << 26) || (o.batchSize & (o.batchSize - 1)))
            throw std::invalid_argument("--batch-size must be a power of two between 1024 and 67108864");
        if (!o.concurrency || o.concurrency > 1024)
            throw std::invalid_argument("--concurrency must be between 1 and 1024");
        if (std::find(patterns.begin(), patterns.end(), o.pattern) == patterns.end())
            throw std::invalid_argument("Unknown input pattern: " + o.pattern);
        return o;
    }

    std::string quoted(const std::string& text)
    {
        std::string out = "\"";
        for (unsigned char c : text)
        {
            if (c == '"' || c == '\\') { out += '\\'; out += c; }
            else if (c >= 32 && c < 127) out += c;
            else
            {
                const char* hex = "0123456789abcdef";
                out += "\\u00"; out += hex[c >> 4]; out += hex[c & 15];
            }
        }
        return out + '"';
    }

    u64 publicSeed(const std::string& value)
    {
        // Only synthetic input generation uses this reproducible public seed.
        // Every protocol PRNG below is seeded separately from the OS.
        u64 hash = 14695981039346656037ull;
        for (unsigned char c : value) { hash ^= c; hash *= 1099511628211ull; }
        return hash;
    }

    struct Data { std::vector<u64> x, y; std::vector<u32> expected; };

    Data dataset(const Options& o)
    {
        std::mt19937_64 rng(publicSeed(o.seed));
        const auto mask = o.bits == 64 ? ~u64(0) : (u64(1) << o.bits) - 1;
        Data data;
        data.x.resize(o.n); data.y.resize(o.n);
        for (u64 i = 0; i < o.n; ++i)
        {
            if (o.pattern == "random") { data.x[i] = rng() & mask; data.y[i] = rng() & mask; }
            else if (o.pattern == "equal") data.x[i] = data.y[i] = mask / 3;
            else if (o.pattern == "max") data.x[i] = data.y[i] = mask;
            else if (o.pattern == "interleaved") { data.x[i] = (2 * i) & mask; data.y[i] = (2 * i + 1) & mask; }
            else if (o.pattern == "duplicates")
            {
                const auto range = o.bits < 3 ? u64(1) << o.bits : 8;
                data.x[i] = rng() % range; data.y[i] = rng() % range;
            }
            else
            {
                const auto split = u64(1) << (o.bits - 1);
                data.x[i] = rng() & (split - 1);
                data.y[i] = split | (rng() & (split - 1));
            }
        }
        std::sort(data.x.begin(), data.x.end());
        std::sort(data.y.begin(), data.y.end());
        data.expected.reserve(2 * o.n);
        u64 x = 0, y = 0;
        while (x < o.n || y < o.n)
            if (y == o.n || (x < o.n && data.x[x] <= data.y[y]))
                data.expected.push_back(static_cast<u32>(x++));
            else data.expected.push_back(static_cast<u32>(o.n + y++));
        return data;
    }

    BinMatrix encode(const std::vector<u64>& values, u64 bits)
    {
        BinMatrix out(values.size(), bits);
        for (u64 row = 0; row < values.size(); ++row)
            for (u64 byte = 0; byte < out.bytesPerEntry(); ++byte)
                out(row, byte) = static_cast<u8>(values[row] >> (8 * byte));
        return out;
    }

    template<typename... Tasks>
    void complete(Tasks&&... tasks)
    {
        auto results = macoro::sync_wait(macoro::when_all_ready(std::forward<Tasks>(tasks)...));
        // when_all_ready itself does not propagate failures of its children.
        std::apply([](auto&... result) { (result.result(), ...); }, results);
    }

    double elapsed(Clock::time_point begin, Clock::time_point end)
    { return std::chrono::duration<double, std::milli>(end - begin).count(); }

    struct Counters { u64 sent = 0, received = 0; };
    Counters count(coproto::Socket& sock) { return { sock.bytesSent(), sock.bytesReceived() }; }
    Counters difference(Counters end, Counters begin) { return { end.sent - begin.sent, end.received - begin.received }; }

    struct Measurement
    {
        double setupMs = 0, offlineMs = 0, onlineMs = 0, wallMs = 0;
        Counters offline[2], online[2];
    };

    void verify(const AdditivePerm& a, const AdditivePerm& b, const Data& data)
    {
        if (a.size() != data.expected.size() || b.size() != data.expected.size())
            throw std::runtime_error("Verification failed: incorrect output size");
        for (u64 i = 0; i < a.size(); ++i)
            if ((a.mShare[i] ^ b.mShare[i]) != data.expected[i])
                throw std::runtime_error("Verification failed: stable gather index mismatch at output " + std::to_string(i) +
                    ", got " + std::to_string(a.mShare[i] ^ b.mShare[i]) + ", expected " + std::to_string(data.expected[i]));
    }

    void report(const Options& o, const PiLogStar& protocol, const Measurement& m)
    {
        std::cout << std::fixed << std::setprecision(3)
            << "{\"type\":\"benchmark\",\"protocol\":\"pi-logstar\",\"transport\":"
            << quoted(o.party < 0 ? "local_async" : "tcp") << ",\"party\":" << o.party
            << ",\"real_crypto\":true,\"public_synthetic_inputs\":true,\"verified\":true"
            << ",\"n\":" << o.n << ",\"key_bits\":" << o.bits << ",\"base_case\":" << o.base
            << ",\"block_override\":" << o.block << ",\"batch_size\":" << o.batchSize
            << ",\"packed_enabled\":" << (o.packed ? "true" : "false")
            << ",\"optimized\":" << (o.optimized ? "true" : "false")
            << ",\"shuffle_schedule\":" << quoted(o.shuffleSchedule())
            << ",\"concurrency\":" << o.concurrency << ",\"pattern\":" << quoted(o.pattern)
            << ",\"public_seed\":" << quoted(o.seed) << ",\"padded_n\":" << protocol.paddedSize()
            << ",\"expanded_rows\":" << protocol.expandedSize()
            << ",\"online_gmw_rounds_partial\":" << protocol.gmwRounds()
            << ",\"online_round_bound\":" << protocol.onlineRoundBound()
            << ",\"online_gmw_ands_padded\":" << protocol.paddedAnds()
            << ",\"setup_ms\":" << m.setupMs << ",\"offline_ms\":" << m.offlineMs
            << ",\"online_ms\":" << m.onlineMs << ",\"wall_ms\":" << m.wallMs;
#ifdef __linux__
        rusage usage{};
        if (getrusage(RUSAGE_SELF, &usage) == 0)
            std::cout << ",\"peak_rss_kib\":" << usage.ru_maxrss;
#endif
        const auto beginParty = o.party < 0 ? 0 : o.party;
        const auto endParty = o.party < 0 ? 2 : o.party + 1;
        u64 offlineBytes = 0, onlineBytes = 0;
        for (int party = beginParty; party < endParty; ++party)
        {
            std::cout << ",\"offline_p" << party << "_sent_bytes\":" << m.offline[party].sent
                << ",\"offline_p" << party << "_received_bytes\":" << m.offline[party].received
                << ",\"online_p" << party << "_sent_bytes\":" << m.online[party].sent
                << ",\"online_p" << party << "_received_bytes\":" << m.online[party].received;
            offlineBytes += m.offline[party].sent;
            onlineBytes += m.online[party].sent;
        }
        if (o.party < 0)
            std::cout << ",\"offline_total_sent_bytes\":" << offlineBytes << ",\"online_total_sent_bytes\":" << onlineBytes;
        std::cout << ",\"stage_party\":" << (o.party < 0 ? 0 : o.party) << ",\"stages\":[";
        bool first = true;
        for (const auto& stage : protocol.stages())
        {
            if (!first) std::cout << ',';
            first = false;
            std::cout << "{\"name\":" << quoted(stage.name) << ",\"batches\":" << stage.batches
                << ",\"half_size\":" << stage.halfSize << ",\"block_size\":" << stage.blockSize
                << ",\"gmw_rounds_partial\":" << stage.gmwRounds << ",\"gmw_ands_padded\":" << stage.paddedAnds
                << ",\"sent_bytes\":" << stage.sentBytes << ",\"received_bytes\":" << stage.receivedBytes
                << ",\"milliseconds\":" << stage.milliseconds << '}';
        }
        std::cout << "]}" << std::endl;
    }

    void localRun(const Options& o)
    {
        const auto data = dataset(o);
        auto plainX = encode(data.x, o.bits), plainY = encode(data.y, o.bits);
        auto socks = coproto::LocalAsyncSocket::makePair();
        PRNG prng0(oc::sysRandomSeed()), prng1(oc::sysRandomSeed());
        BinMatrix x[2], y[2];
        x[0] = plainX; x[1].resize(o.n, o.bits);
        y[0].resize(o.n, o.bits); y[1] = plainY;
        {
            prng0.get(x[1].data(), x[1].size());
            prng0.get(y[0].data(), y[0].size());
            x[1].trim(); y[0].trim();
            for (u64 i = 0; i < plainX.size(); ++i)
            { x[0](i) = plainX(i) ^ x[1](i); y[1](i) = plainY(i) ^ y[0](i); }
        }
        CorGenerator cor[2];
        PiLogStar protocol[2];
        AdditivePerm output[2];
        const auto params = o.protocolOptions();
        Measurement m;
        auto wallStart = Clock::now();
        cor[0].init(socks[0].fork(), prng0, 0, o.concurrency, o.batchSize, false);
        cor[1].init(socks[1].fork(), prng1, 1, o.concurrency, o.batchSize, false);
        for (u64 party = 0; party < 2; ++party)
        { protocol[party].init(o.n, o.bits, cor[party], params); protocol[party].preprocess(); }
        auto offlineStart = Clock::now();
        const Counters before[2] = { count(socks[0]), count(socks[1]) };
        complete(cor[0].start(), cor[1].start(),
            protocol[0].prepare(socks[0], prng0), protocol[1].prepare(socks[1], prng1));
        complete(socks[0].flush(), socks[1].flush());
        auto onlineStart = Clock::now();
        const Counters prepared[2] = { count(socks[0]), count(socks[1]) };
        complete(protocol[0].merge(x[0], y[0], output[0], socks[0], prng0),
            protocol[1].merge(x[1], y[1], output[1], socks[1], prng1));
        complete(socks[0].flush(), socks[1].flush());
        auto onlineEnd = Clock::now();
        for (u64 party = 0; party < 2; ++party)
        {
            m.offline[party] = difference(prepared[party], before[party]);
            m.online[party] = difference(count(socks[party]), prepared[party]);
        }
        m.setupMs = elapsed(wallStart, offlineStart); m.offlineMs = elapsed(offlineStart, onlineStart);
        m.onlineMs = elapsed(onlineStart, onlineEnd); m.wallMs = elapsed(wallStart, onlineEnd);
        // Deliberate output reconstruction for the test oracle, after timing.
        verify(output[0], output[1], data);

        report(o, protocol[0], m);
    }

    void networkRun(const Options& o)
    {
#ifdef COPROTO_ENABLE_BOOST
        const auto data = dataset(o);
        auto sock = coproto::asioConnect(o.address, o.party == 0);
        // Match public configuration before consuming any protocol correlations.
        const auto pattern = std::find(patterns.begin(), patterns.end(), o.pattern) - patterns.begin();
        // Bit zero is the existing optimization flag. Streaming therefore retains its original handshake.
        const u64 flags = static_cast<u64>(o.optimized) | (static_cast<u64>(o.pipelineShuffleCorrections) << 1);
        const std::array<u64, 12> config = { 3, o.n, o.bits, o.base, o.block,
            o.batchSize, o.concurrency, static_cast<u64>(pattern), publicSeed(o.seed), static_cast<u64>(o.packed),
            flags, static_cast<u64>(o.party) };
        std::array<u64, 12> peer{};
        complete(sock.send(coproto::copy(config)), sock.recv(peer));
        peer.back() ^= 1;
        if (peer != config) throw std::runtime_error("The parties supplied different public configurations");

        BinMatrix x(o.n, o.bits), y(o.n, o.bits);
        if (o.party == 0) x = encode(data.x, o.bits);
        else y = encode(data.y, o.bits);
        PRNG prng(oc::sysRandomSeed());
        CorGenerator cor;
        PiLogStar protocol;
        AdditivePerm output, peerOutput;
        Measurement m;
        auto wallStart = Clock::now();
        cor.init(sock.fork(), prng, o.party, o.concurrency, o.batchSize, false);
        protocol.init(o.n, o.bits, cor, o.protocolOptions());
        protocol.preprocess();
        auto offlineStart = Clock::now();
        auto before = count(sock);
        complete(cor.start(), protocol.prepare(sock, prng));
        complete(sock.flush());
        const auto offlineEnd = Clock::now();
        const auto offlineDone = count(sock);
        // Finish both parties' offline measurements before either sends online
        // traffic. Synchronization traffic itself is outside phase counters.
        std::array<u64, 1> barrier = { 1 }, peerBarrier{};
        complete(sock.send(coproto::copy(barrier)), sock.recv(peerBarrier));
        complete(sock.flush());
        if (peerBarrier != barrier) throw std::runtime_error("Offline phase synchronization failed");
        auto onlineStart = Clock::now();
        auto prepared = count(sock);
        complete(protocol.merge(x, y, output, sock, prng));
        complete(sock.flush());
        auto onlineEnd = Clock::now();
        m.offline[o.party] = difference(offlineDone, before);
        m.online[o.party] = difference(count(sock), prepared);
        m.setupMs = elapsed(wallStart, offlineStart); m.offlineMs = elapsed(offlineStart, offlineEnd);
        m.onlineMs = elapsed(onlineStart, onlineEnd); m.wallMs = elapsed(wallStart, onlineEnd);
        // This executable is a public-input benchmark. Opening its output is
        // intentional and separate from the secure API and measured traffic.
        barrier[0] = 2;
        complete(sock.send(coproto::copy(barrier)), sock.recv(peerBarrier));
        if (peerBarrier != barrier) throw std::runtime_error("Online phase synchronization failed");
        peerOutput.mShare.resize(output.size());
        complete(sock.send(coproto::copy(output.mShare)), sock.recv(peerOutput.mShare));
        complete(sock.flush());
        verify(output, peerOutput, data);
        report(o, protocol, m);
#else
        (void)o;
        throw std::runtime_error("TCP support requires SECUREJOIN_ENABLE_BOOST=ON");
#endif
    }

    void plan(const Options& o)
    {
        auto socks = coproto::LocalAsyncSocket::makePair();
        PRNG prng(oc::sysRandomSeed());
        CorGenerator cor;
        cor.init(socks[0].fork(), prng, 0, o.concurrency, o.batchSize, false);
        PiLogStar protocol;
        protocol.init(o.n, o.bits, cor, o.protocolOptions());
        const auto& requests = *cor.mGenState;
        std::cout << "{\"type\":\"public_schedule\",\"n\":" << o.n << ",\"key_bits\":" << o.bits
            << ",\"base_case\":" << o.base << ",\"block_override\":" << o.block
            << ",\"optimized\":" << (o.optimized ? "true" : "false")
            << ",\"shuffle_schedule\":" << quoted(o.shuffleSchedule())
            << ",\"padded_ands\":" << protocol.paddedAnds() << ",\"round_bound\":" << protocol.onlineRoundBound()
            << ",\"expanded_rows\":" << protocol.expandedSize() << ",\"path\":" << quoted(protocol.stages()[0].name);
        // A public wire-payload model, excluding transport/session framing.
        // The general recursive radix path is intentionally not modeled here.
        if (protocol.stages()[0].name == "packed_partition")
        {
            const auto block = protocol.stages()[0].blockSize;
            const auto blocks = 2 * o.n / block;
            u64 idBits = 0, rankBits = 0;
            for (auto v = blocks; v > 1; v /= 2) ++idBits;
            for (auto v = 2 * o.n; v > 1; v /= 2) ++rankBits;
            const auto blockBytes = oc::divCeil(idBits + 1 + block * o.bits, 8);
            const auto recordBytes = oc::divCeil(2 * rankBits + 1, 8);
            const auto payload = protocol.paddedAnds() / 2 + blocks * (2 * blockBytes + 12)
                + 8 * o.n * recordBytes + 2 * oc::divCeil(4 * o.n, 8) + 16 * o.n;
            std::cout << ",\"online_payload_bytes\":" << payload;
        }
        else if (protocol.stages().size() == 1)
            std::cout << ",\"online_payload_bytes\":" << protocol.paddedAnds() / 2;
        std::cout << ",\"offline_requests_per_party\":{\"binary_ole\":" << requests.mNumOle
            << ",\"random_ot\":" << requests.mNumOt << ",\"f4_bit_ot\":" << requests.mNumF4BitOt
            << ",\"trit_ot\":" << requests.mNumTritOt << ",\"batches\":" << requests.mBatches.size()
            << "},\"stages\":[";
        bool first = true;
        for (const auto& stage : protocol.stages())
        {
            if (!first) std::cout << ',';
            first = false;
            std::cout << "{\"name\":" << quoted(stage.name) << ",\"padded_ands\":" << stage.paddedAnds
                << ",\"gmw_rounds\":" << stage.gmwRounds << '}';
        }
        std::cout << "]}" << std::endl;
    }
}

void secJoin::LogStar_benchmark(const oc::CLP& cmd)
{
    const auto o = parse(cmd);
    if (o.help)
    {
        std::cout << "Usage: secJoinfrontend -bench -logstar [--n 1024] [--bits 32] [--base 16] [--block 0]\n"
            "  [--batch-size 262144] [--concurrency 2] [--seed public-seed]\n"
            "  [--shuffle-schedule pipelined|streaming] (default: pipelined)\n"
            "  [--pattern random|equal|disjoint|interleaved|max|duplicates]\n"
            "  [--party 0|1 --address 127.0.0.1:12123] [--packed 0|1] [--optimized 0|1] [--plan]\n\n"
            "Default: both parties in one process using LocalAsyncSocket.\n"
            "Synthetic CLI keys support 1..64 bits; the library API supports 1..256 bits.\n"
            "TCP: run matching commands on two hosts; party 0 listens, party 1 connects.\n"
            "All benchmark data are public synthetic inputs. Crypto uses fresh private OS randomness.\n"
            "Verification deliberately reconstructs outputs after all timing/byte measurements.\n"
            "JSONL GMW round counts exclude permutation, bit-injection and offline rounds.\n"
            "Communication counts are coproto bytes, including protocol framing but excluding TCP/IP headers.\n";
        return;
    }
    if (o.plan) plan(o);
    else if (o.party < 0) localRun(o);
    else networkRun(o);
    return;
}
