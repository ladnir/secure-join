#pragma once
#include <array>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <ctime>
#include <fcntl.h>
#include <ostream>
#include <stdexcept>
#include <string>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <unistd.h>

namespace phase_probe {
using Count = std::uint64_t;
using Steady = std::chrono::steady_clock;
struct Bytes { Count sent, received; };
struct Sample {
    const char* name;
    std::string key;
    Steady::time_point steady;
    std::int64_t realNs, hookSystemNs;
    Count rawNs, userUs, systemUs, threadCpuNs, tid, hookRawNs;
    Bytes protocol, correlation;
};
struct State {
    void* protocol = nullptr;
    void* correlation = nullptr;
    Bytes (*counts)(void*) = nullptr;
    std::array<Sample, 24> samples{};
    std::size_t size = 0;
    std::array<Count, 4> requests{};
    int directory = -1;
    std::string id;
    unsigned party = 0;
};
inline State state;
inline Count clockNs(clockid_t id) {
    timespec value{};
    if (clock_gettime(id, &value)) throw std::runtime_error("phase clock_gettime failed");
    return static_cast<Count>(value.tv_sec)*1000000000ULL + value.tv_nsec;
}
inline Count micros(const timeval& value) {
    return static_cast<Count>(value.tv_sec)*1000000ULL + value.tv_usec;
}
inline void publish(const std::string& name) {
    int fd = openat(state.directory, name.c_str(), O_CREAT|O_EXCL|O_WRONLY|O_CLOEXEC, 0600);
    if (fd < 0 || close(fd) != 0) throw std::runtime_error("failed to publish phase marker " + name);
}
inline void acknowledge(const std::string& filename) {
    const auto deadline = Steady::now()+std::chrono::seconds(5);
    const timespec pause{0, 250000};
    while (faccessat(state.directory, filename.c_str(), F_OK, 0) != 0) {
        if (errno != ENOENT || Steady::now() >= deadline)
            throw std::runtime_error("Windows phase observer acknowledgement failed for " + filename);
        nanosleep(&pause, nullptr);
    }
}
inline Steady::time_point paper_time(const char* name) {
    if (!state.counts) return Steady::now();
    auto& s = state.samples.at(state.size);
    auto initial = clockNs(CLOCK_MONOTONIC_RAW);
    auto initialSystem = std::chrono::system_clock::now();
    s.name = name;
    s.key = state.id + ".p" + std::to_string(state.party) + ".s" + std::to_string(state.size) + "." + name;
    publish(s.key + ".req");
    acknowledge(s.key + ".ack");
    // The Windows observer timestamps immediately before creating .ack, and after
    // observing .done. All readings below lie between those two Windows QPC values.
    s.steady = Steady::now();
    s.realNs = std::chrono::duration_cast<std::chrono::nanoseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
    s.rawNs = clockNs(CLOCK_MONOTONIC_RAW);
    s.threadCpuNs = clockNs(CLOCK_THREAD_CPUTIME_ID);
    rusage usage{};
    if (getrusage(RUSAGE_SELF, &usage)) throw std::runtime_error("phase getrusage failed");
    s.userUs = micros(usage.ru_utime);
    s.systemUs = micros(usage.ru_stime);
    s.tid = static_cast<Count>(syscall(SYS_gettid));
    s.protocol = state.counts(state.protocol);
    s.correlation = state.counts(state.correlation);
    publish(s.key + ".done");
    s.hookRawNs = clockNs(CLOCK_MONOTONIC_RAW) - initial;
    s.hookSystemNs = std::chrono::duration_cast<std::chrono::nanoseconds>(
        std::chrono::system_clock::now()-initialSystem).count();
    ++state.size;
    return s.steady;
}
inline void mark(const char* name) { (void)paper_time(name); }
template<class Socket>
void bind(Socket& protocol, Socket& correlation, unsigned party) {
    const char* directory = std::getenv("LOGSTAR_CLOCK_DIR");
    const char* runId = std::getenv("LOGSTAR_CLOCK_RUN");
    state.id = runId ? runId : "";
    if (!directory || state.id.size()!=32 || state.id.find_first_not_of("abcdef0123456789")!=std::string::npos || party>1)
        throw std::runtime_error("Missing or invalid Windows-clock diagnostic run identity");
    state.directory = open(directory, O_RDONLY|O_DIRECTORY|O_CLOEXEC);
    if (state.directory < 0) throw std::runtime_error("Cannot open Windows-clock relay directory");
    state.party = party;
    state.protocol = &protocol;
    state.correlation = &correlation;
    state.counts = [](void* ptr) {
        auto& sock = *static_cast<Socket*>(ptr);
        return Bytes{sock.bytesSent(), sock.bytesReceived()};
    };
}
inline void report(std::ostream& out) {
    if (!state.size) return;
    const auto& start = state.samples[0];
    out << ",\"phase_profile\":{\"version\":2,\"run_id\":\"" << state.id
        << "\",\"request_counts\":{\"binary_ole\":" << state.requests[0] << ",\"random_ot\":" << state.requests[1]
        << ",\"f4_bit_ot\":" << state.requests[2] << ",\"trit_ot\":" << state.requests[3] << "},\"events\":[";
    for (std::size_t i=0; i<state.size; ++i) {
        if (i) out << ',';
        const auto& s=state.samples[i];
        out << "{\"name\":\"" << s.name << "\",\"key\":\"" << s.key << "\",\"wall_ns\":"
            << std::chrono::duration_cast<std::chrono::nanoseconds>(s.steady-start.steady).count()
            << ",\"system_ns\":" << s.realNs << ",\"raw_ns\":" << s.rawNs
            << ",\"process_user_us\":" << s.userUs << ",\"process_system_us\":" << s.systemUs
            << ",\"hook_raw_ns\":" << s.hookRawNs << ",\"hook_system_ns\":" << s.hookSystemNs << ",\"thread_cpu_ns\":" << s.threadCpuNs
            << ",\"tid\":" << s.tid << ",\"protocol_sent\":" << s.protocol.sent-start.protocol.sent
            << ",\"protocol_received\":" << s.protocol.received-start.protocol.received
            << ",\"correlation_sent\":" << s.correlation.sent-start.correlation.sent
            << ",\"correlation_received\":" << s.correlation.received-start.correlation.received << '}';
    }
    out << "]}";
}
}
