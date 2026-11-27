#ifndef MASKD_OPF_SHM_PROTOCOL_HPP
#define MASKD_OPF_SHM_PROTOCOL_HPP

#include <cstdint>

namespace maskd_opf {

constexpr uint32_t SHM_MAGIC = 0x4D534B44u; // "MSKD"
constexpr uint32_t SHM_ABI_VERSION = 1u;
constexpr uint32_t MAX_WINDOW_TOKENS = 4096u;
constexpr uint32_t NUM_OPF_CLASSES = 33u;

enum class Status : uint32_t {
    Ok = 0,
    InvalidHeader = 1,
    InferenceError = 2,
    NonFiniteOutput = 3,
    GenerationMismatch = 4,
};

/// 64-byte cache-line aligned zero-copy shared memory window slot.
struct alignas(64) ShmWindowSlot {
    uint32_t magic;
    uint32_t abi_version;
    uint64_t worker_gen;
    uint64_t task_id;
    uint32_t n_tokens;
    uint32_t n_classes;
    uint32_t status;
    uint32_t reserved;
    int32_t token_ids[MAX_WINDOW_TOKENS];
    float logprobs[MAX_WINDOW_TOKENS * NUM_OPF_CLASSES];
};

/// 32-byte fixed-size UDS control frame (zero serialization overhead).
struct alignas(8) UdsControlFrame {
    uint32_t magic;
    uint32_t n_tokens;
    uint64_t worker_gen;
    uint64_t task_id;
    uint32_t status;
    uint32_t flags;
};

static_assert(sizeof(UdsControlFrame) == 32, "UdsControlFrame must be 32 bytes");

} // namespace maskd_opf

#endif
