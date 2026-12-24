import {
  GeneratedSourceFile,
  LoadedApkInfo,
  ProtectionBuildResult,
  ProtectionConfig,
  StrippedMethodRecord,
} from './types';

function groupMethodsByClass(records: StrippedMethodRecord[]) {
  const map = new Map<string, StrippedMethodRecord[]>();
  for (const r of records) {
    const list = map.get(r.className) ?? [];
    list.push(r);
    map.set(r.className, list);
  }
  return map;
}

export function generateCustomNdkProject(
  config: ProtectionConfig,
  apkInfo: LoadedApkInfo | null,
  buildResult: ProtectionBuildResult | null
): GeneratedSourceFile[] {
  const libName = config.nativeLibName.replace(/[^a-zA-Z0-9_]/g, '') || 'vanguard_core';
  const ns = config.engineName.replace(/[^a-zA-Z0-9_]/g, '').toLowerCase() || 'dexvanguard';
  const magic = (config.vaultMagic || 'DVG1').padEnd(4, 'X').slice(0, 4);
  const certHex =
    buildResult?.signingCertSha256Hex || apkInfo?.certSha256Hex || '00'.repeat(32);
  const stripped = buildResult?.strippedRecords ?? [];
  const grouped = groupMethodsByClass(stripped);

  const cmakeLists = `cmake_minimum_required(VERSION 3.22.1)
project("${ns}_runtime" LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_library(${libName} SHARED
    native_vm_bridge.cpp
    anti_tamper.cpp
)

# Harden binary: strip symbols except JNI_OnLoad, enable RELRO & stack protector
target_compile_options(${libName} PRIVATE
    -O2
    -fvisibility=hidden
    -fvisibility-inlines-hidden
    -fstack-protector-strong
    -ffunction-sections
    -fdata-sections
    -fno-rtti
    -fno-exceptions
)

target_link_options(${libName} PRIVATE
    -Wl,--version-script=\${CMAKE_CURRENT_SOURCE_DIR}/symbols.map
    -Wl,--gc-sections
    -Wl,-z,relro,-z,now
    -Wl,--exclude-libs,ALL
)

find_library(log-lib log)
find_library(android-lib android)
find_library(z-lib z)

target_link_libraries(${libName}
    \${android-lib}
    \${log-lib}
    \${z-lib}
)
`;

  const symbolsMap = `{
  global:
    JNI_OnLoad;
  local:
    *;
};
`;

  const syscallGuardHpp = `#pragma once
#include <cstdint>
#include <cstddef>
#include <sys/types.h>
#include <sys/syscall.h>
#include <linux/fcntl.h>

namespace ${ns}::sys {

// Direct SVC #0 syscall wrappers bypass userland libc.so hooks (e.g. Frida Interceptor on openat/read)
#if defined(__aarch64__)
__attribute__((always_inline))
inline long raw_syscall3(long num, long a0, long a1, long a2) {
    register long x8 __asm__("x8") = num;
    register long x0 __asm__("x0") = a0;
    register long x1 __asm__("x1") = a1;
    register long x2 __asm__("x2") = a2;
    __asm__ volatile("svc #0"
        : "+r"(x0)
        : "r"(x8), "r"(x1), "r"(x2)
        : "memory", "cc");
    return x0;
}

__attribute__((always_inline))
inline long raw_syscall4(long num, long a0, long a1, long a2, long a3) {
    register long x8 __asm__("x8") = num;
    register long x0 __asm__("x0") = a0;
    register long x1 __asm__("x1") = a1;
    register long x2 __asm__("x2") = a2;
    register long x3 __asm__("x3") = a3;
    __asm__ volatile("svc #0"
        : "+r"(x0)
        : "r"(x8), "r"(x1), "r"(x2), "r"(x3)
        : "memory", "cc");
    return x0;
}
#else
#include <unistd.h>
inline long raw_syscall3(long num, long a0, long a1, long a2) {
    return syscall(num, a0, a1, a2);
}
inline long raw_syscall4(long num, long a0, long a1, long a2, long a3) {
    return syscall(num, a0, a1, a2, a3);
}
#endif

inline int raw_openat(int dirfd, const char* path, int flags, int mode = 0) {
    return static_cast<int>(raw_syscall4(__NR_openat, dirfd, reinterpret_cast<long>(path), flags, mode));
}

inline ssize_t raw_read(int fd, void* buf, size_t count) {
    return static_cast<ssize_t>(raw_syscall3(__NR_read, fd, reinterpret_cast<long>(buf), static_cast<long>(count)));
}

inline int raw_close(int fd) {
    return static_cast<int>(raw_syscall3(__NR_close, fd, 0, 0));
}

inline off_t raw_lseek(int fd, off_t offset, int whence) {
    return static_cast<off_t>(raw_syscall3(__NR_lseek, fd, static_cast<long>(offset), whence));
}

inline int raw_prctl(int option, unsigned long arg2, unsigned long arg3 = 0) {
    return static_cast<int>(raw_syscall4(__NR_prctl, option, static_cast<long>(arg2), static_cast<long>(arg3), 0));
}

} // namespace ${ns}::sys
`;

  const vaultCryptoHpp = `#pragma once
#include <cstdint>
#include <cstddef>
#include <array>
#include <string>
#include <vector>
#include <cstring>

namespace ${ns}::crypto {

constexpr uint8_t VAULT_MAGIC[4] = {'${magic[0]}', '${magic[1]}', '${magic[2]}', '${magic[3]}'};
constexpr uint8_t CIPHER_ID = ${
    config.cipherMode === 'chacha20-poly1305'
      ? 1
      : config.cipherMode === 'aes-256-ctr-hmac'
      ? 2
      : 3
  };

inline uint32_t rotl32(uint32_t v, int n) {
    return (v << n) | (v >> (32 - n));
}

inline uint32_t rotr32(uint32_t v, int n) {
    return (v >> n) | (v << (32 - n));
}

// Pure C++17 SHA-256 (FIPS 180-4) — no OpenSSL dependency required in NDK
inline void sha256_bytes(const uint8_t* data, size_t len, uint8_t out[32]) {
    static constexpr uint32_t K[64] = {
        0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
        0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
        0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
        0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
        0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
        0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
        0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
        0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
    };
    uint32_t h[8] = {
        0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
        0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u
    };

    const uint64_t bit_len = static_cast<uint64_t>(len) * 8ull;
    const size_t rem = (len + 9) % 64;
    const size_t total = (len + 9) + (rem == 0 ? 0 : 64 - rem);
    std::vector<uint8_t> buf(total, 0);
    if (len > 0) std::memcpy(buf.data(), data, len);
    buf[len] = 0x80;
    for (int i = 0; i < 8; ++i) {
        buf[total - 1 - i] = static_cast<uint8_t>((bit_len >> (i * 8)) & 0xFFu);
    }

    for (size_t chunk = 0; chunk < total; chunk += 64) {
        uint32_t w[64];
        const uint8_t* p = buf.data() + chunk;
        for (int i = 0; i < 16; ++i) {
            w[i] = (uint32_t(p[i * 4]) << 24) | (uint32_t(p[i * 4 + 1]) << 16) |
                   (uint32_t(p[i * 4 + 2]) << 8) | uint32_t(p[i * 4 + 3]);
        }
        for (int i = 16; i < 64; ++i) {
            uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
            uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
        for (int i = 0; i < 64; ++i) {
            uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
            uint32_t ch = (e & f) ^ ((~e) & g);
            uint32_t temp1 = hh + S1 + ch + K[i] + w[i];
            uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
            uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            uint32_t temp2 = S0 + maj;
            hh = g; g = f; f = e; e = d + temp1;
            d = c; c = b; b = a; a = temp1 + temp2;
        }
        h[0] += a; h[1] += b; h[2] += c; h[3] += d;
        h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
    }

    for (int i = 0; i < 8; ++i) {
        out[i * 4 + 0] = static_cast<uint8_t>((h[i] >> 24) & 0xFFu);
        out[i * 4 + 1] = static_cast<uint8_t>((h[i] >> 16) & 0xFFu);
        out[i * 4 + 2] = static_cast<uint8_t>((h[i] >> 8) & 0xFFu);
        out[i * 4 + 3] = static_cast<uint8_t>(h[i] & 0xFFu);
    }
}

inline std::string sha256_hex(const uint8_t* data, size_t len) {
    static constexpr char HEX[] = "0123456789abcdef";
    uint8_t digest[32];
    sha256_bytes(data, len, digest);
    std::string out(64, '0');
    for (int i = 0; i < 32; ++i) {
        out[i * 2] = HEX[(digest[i] >> 4) & 0xF];
        out[i * 2 + 1] = HEX[digest[i] & 0xF];
    }
    return out;
}

// Exact match for TypeScript deriveVaultKey()
inline void derive_vault_key(
    const std::string& cert_sha256_hex,
    bool cert_bind_enabled,
    const uint8_t salt16[16],
    uint8_t out_key32[32]
) {
    std::string material = (cert_bind_enabled ? cert_sha256_hex : std::string("OPEN_CERT")) +
        "|${config.engineName}|${magic}|${config.packageName}";
    std::vector<uint8_t> combined(material.size() + 16);
    std::memcpy(combined.data(), material.data(), material.size());
    std::memcpy(combined.data() + material.size(), salt16, 16);
    sha256_bytes(combined.data(), combined.size(), out_key32);
}

inline void quarter_round(uint32_t s[16], int a, int b, int c, int d) {
    s[a] += s[b]; s[d] = rotl32(s[d] ^ s[a], 16);
    s[c] += s[d]; s[b] = rotl32(s[b] ^ s[c], 12);
    s[a] += s[b]; s[d] = rotl32(s[d] ^ s[a], 8);
    s[c] += s[d]; s[b] = rotl32(s[b] ^ s[c], 7);
}

// Pure from-scratch ARX-256 keystream (matches TypeScript protector output)
inline void arx256_xor_stream(
    const uint8_t* input,
    uint8_t* output,
    size_t len,
    const uint8_t key32[32],
    const uint8_t nonce16[16]
) {
    uint32_t state[16];
    auto load_le32 = [](const uint8_t* p) -> uint32_t {
        return uint32_t(p[0]) | (uint32_t(p[1]) << 8) | (uint32_t(p[2]) << 16) | (uint32_t(p[3]) << 24);
    };

    uint32_t block_counter = 0;
    for (size_t offset = 0; offset < len; offset += 64) {
        state[0] = 0x44455856u; // "DEXV"
        state[1] = 0x414E4755u; // "ANGU"
        state[2] = 0x41524431u; // "ARD1"
        state[3] = 0x53414645u; // "SAFE"
        for (int i = 0; i < 8; ++i) {
            state[4 + i] = load_le32(key32 + ((i * 4) % 32));
        }
        state[12] = block_counter++;
        state[13] = load_le32(nonce16 + 0);
        state[14] = load_le32(nonce16 + 4);
        state[15] = load_le32(nonce16 + 8) ^ load_le32(nonce16 + 12);

        uint32_t working[16];
        std::memcpy(working, state, sizeof(state));
        for (int round = 0; round < 10; ++round) {
            quarter_round(working, 0, 4, 8, 12);
            quarter_round(working, 1, 5, 9, 13);
            quarter_round(working, 2, 6, 10, 14);
            quarter_round(working, 3, 7, 11, 15);
            quarter_round(working, 0, 5, 10, 15);
            quarter_round(working, 1, 6, 11, 12);
            quarter_round(working, 2, 7, 8, 13);
            quarter_round(working, 3, 4, 9, 14);
        }

        uint8_t ks[64];
        for (int i = 0; i < 16; ++i) {
            uint32_t w = working[i] + state[i];
            ks[i * 4 + 0] = uint8_t(w & 0xFF);
            ks[i * 4 + 1] = uint8_t((w >> 8) & 0xFF);
            ks[i * 4 + 2] = uint8_t((w >> 16) & 0xFF);
            ks[i * 4 + 3] = uint8_t((w >> 24) & 0xFF);
        }

        size_t chunk = (len - offset < 64) ? (len - offset) : 64;
        for (size_t j = 0; j < chunk; ++j) {
            output[offset + j] = input[offset + j] ^ ks[j];
        }
    }
}

// Constant-time secure wipe to prevent decrypted code_item leftovers in stack/heap
inline void secure_zero(volatile void* ptr, size_t len) {
    volatile uint8_t* p = reinterpret_cast<volatile uint8_t*>(ptr);
    while (len--) {
        *p++ = 0;
    }
}

} // namespace ${ns}::crypto
`;

  const antiTamperHpp = `#pragma once
#include <cstdint>
#include <string>

namespace ${ns}::guard {

struct TamperReport {
    bool frida_detected;
    bool debugger_detected;
    bool hook_trampoline_detected;
    bool repackaging_detected;
    std::string apk_path;
    std::string runtime_cert_sha256_hex;
};

void enforce_process_hardening();
TamperReport run_integrity_audit();
std::string extract_apk_signing_cert_sha256(const std::string& apk_path);

} // namespace ${ns}::guard
`;

  const antiTamperCpp = `#include "anti_tamper.hpp"
#include "syscall_guard.hpp"
#include "vault_crypto.hpp"
#include <sys/prctl.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <fcntl.h>
#include <cstring>
#include <cstdlib>
#include <vector>
#include <dlfcn.h>

namespace ${ns}::guard {

static bool contains_icase(const char* hay, const char* needle) {
    if (!hay || !needle) return false;
    size_t nlen = std::strlen(needle);
    for (const char* p = hay; *p; ++p) {
        size_t i = 0;
        while (i < nlen && p[i]) {
            char a = p[i];
            char b = needle[i];
            if (a >= 'A' && a <= 'Z') a += 32;
            if (b >= 'A' && b <= 'Z') b += 32;
            if (a != b) break;
            ++i;
        }
        if (i == nlen) return true;
    }
    return false;
}

void enforce_process_hardening() {
${
  config.disablePtraceDumpable
    ? `    // Block ptrace attach and /proc/pid/mem dumps from non-root processes
    sys::raw_prctl(PR_SET_DUMPABLE, 0);`
    : `    // PR_SET_DUMPABLE hardening disabled by policy`
}
}

static bool scan_proc_maps_for_hooks(std::string& out_apk_path) {
    int fd = sys::raw_openat(AT_FDCWD, "/proc/self/maps", O_RDONLY);
    if (fd < 0) return false;

    char buf[4096];
    std::string accum;
    ssize_t n;
    while ((n = sys::raw_read(fd, buf, sizeof(buf) - 1)) > 0) {
        buf[n] = '\\0';
        accum.append(buf, static_cast<size_t>(n));
    }
    sys::raw_close(fd);

    // Locate base.apk path directly from kernel maps (cannot be spoofed via Java PackageManager)
    size_t pos = 0;
    while (pos < accum.size()) {
        size_t eol = accum.find('\\n', pos);
        if (eol == std::string::npos) eol = accum.size();
        std::string line = accum.substr(pos, eol - pos);
        pos = eol + 1;

        if (out_apk_path.empty() && line.find(".apk") != std::string::npos) {
            size_t slash = line.find('/');
            if (slash != std::string::npos) {
                out_apk_path = line.substr(slash);
            }
        }

${
  config.antiFridaSyscallScan
    ? `        if (contains_icase(line.c_str(), "frida") ||
            contains_icase(line.c_str(), "gum-js-loop") ||
            contains_icase(line.c_str(), "linjector")) {
            return true;
        }`
    : ''
}
${
  config.antiXposedMagiskCheck
    ? `        if (contains_icase(line.c_str(), "xposed") ||
            contains_icase(line.c_str(), "lsposed") ||
            contains_icase(line.c_str(), "zygisk") ||
            contains_icase(line.c_str(), "riru")) {
            return true;
        }`
    : ''
}
    }
    return false;
}

static bool check_tracer_pid() {
    int fd = sys::raw_openat(AT_FDCWD, "/proc/self/status", O_RDONLY);
    if (fd < 0) return false;
    char buf[2048];
    ssize_t n = sys::raw_read(fd, buf, sizeof(buf) - 1);
    sys::raw_close(fd);
    if (n <= 0) return false;
    buf[n] = '\\0';

    const char* tp = std::strstr(buf, "TracerPid:");
    if (!tp) return false;
    int pid = std::atoi(tp + 10);
    return pid != 0;
}

${
  config.antiFridaPortProbe
    ? `static bool probe_frida_dbus_ports() {
    const uint16_t ports[] = {27042, 27043};
    for (uint16_t port : ports) {
        int sock = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
        if (sock < 0) continue;
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_port = htons(port);
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        int rc = connect(sock, reinterpret_cast<sockaddr*>(&addr), sizeof(addr));
        if (rc == 0) {
            // Send Frida D-Bus AUTH probe
            const char auth[] = "\\x00AUTH\\r\\n";
            send(sock, auth, sizeof(auth) - 1, MSG_NOSIGNAL);
            char resp[16] = {0};
            ssize_t r = recv(sock, resp, sizeof(resp) - 1, 0);
            close(sock);
            if (r > 0 && std::strstr(resp, "REJECTED") != nullptr) {
                return true;
            }
        } else {
            close(sock);
        }
    }
    return false;
}`
    : `static bool probe_frida_dbus_ports() { return false; }`
}

${
  config.antiFridaTrampolineCheck
    ? `static bool detect_arm64_inline_trampoline(void* fn_ptr) {
#if defined(__aarch64__)
    if (!fn_ptr) return false;
    const uint32_t* insns = reinterpret_cast<const uint32_t*>(fn_ptr);
    // Check common Frida Gum / Dobby ARM64 prologue hook patterns:
    // 0x58000050 (LDR X16, #8) followed by 0xD61F0200 (BR X16)
    if (insns[0] == 0x58000050u && insns[1] == 0xD61F0200u) return true;
    // Unconditional B <imm26> at function entry (opcode 0x14000000 mask 0xFC000000)
    if ((insns[0] & 0xFC000000u) == 0x14000000u) return true;
#endif
    return false;
}`
    : `static bool detect_arm64_inline_trampoline(void*) { return false; }`
}

static uint32_t le32(const uint8_t* p) {
    return uint32_t(p[0]) | (uint32_t(p[1]) << 8) | (uint32_t(p[2]) << 16) | (uint32_t(p[3]) << 24);
}

static uint64_t le64(const uint8_t* p) {
    return uint64_t(le32(p)) | (uint64_t(le32(p + 4)) << 32);
}

static bool read_at(int fd, off_t off, void* dst, size_t len) {
    if (sys::raw_lseek(fd, off, SEEK_SET) != off) return false;
    uint8_t* p = reinterpret_cast<uint8_t*>(dst);
    size_t got = 0;
    while (got < len) {
        ssize_t n = sys::raw_read(fd, p + got, len - got);
        if (n <= 0) return false;
        got += static_cast<size_t>(n);
    }
    return true;
}

std::string extract_apk_signing_cert_sha256(const std::string& apk_path) {
    if (apk_path.empty()) return "";
    int fd = sys::raw_openat(AT_FDCWD, apk_path.c_str(), O_RDONLY);
    if (fd < 0) return "";

    off_t file_size = sys::raw_lseek(fd, 0, SEEK_END);
    if (file_size < 22) {
        sys::raw_close(fd);
        return "";
    }

    // 1. Scan tail for ZIP End of Central Directory (PK\\x05\\x06)
    size_t tail_len = static_cast<size_t>(file_size < 65557 ? file_size : 65557);
    std::vector<uint8_t> tail(tail_len);
    if (!read_at(fd, file_size - static_cast<off_t>(tail_len), tail.data(), tail_len)) {
        sys::raw_close(fd);
        return "";
    }

    uint32_t cd_offset = 0;
    bool found_eocd = false;
    for (size_t i = tail_len - 22; i + 1 > 0; --i) {
        if (tail[i] == 0x50 && tail[i + 1] == 0x4B && tail[i + 2] == 0x05 && tail[i + 3] == 0x06) {
            cd_offset = le32(tail.data() + i + 16);
            found_eocd = true;
            break;
        }
        if (i == 0) break;
    }
    if (!found_eocd || cd_offset < 32) {
        sys::raw_close(fd);
        return "";
    }

    // 2. Check APK Signature Block v2 footer ("APK Sig Block 42") immediately before Central Directory
    uint8_t footer[24];
    if (!read_at(fd, static_cast<off_t>(cd_offset) - 24, footer, 24)) {
        sys::raw_close(fd);
        return "";
    }
    if (std::memcmp(footer + 8, "APK Sig Block 42", 16) != 0) {
        sys::raw_close(fd);
        return "";
    }

    uint64_t block_size = le64(footer);
    if (block_size < 32 || block_size > cd_offset) {
        sys::raw_close(fd);
        return "";
    }

    off_t block_start = static_cast<off_t>(cd_offset) - static_cast<off_t>(block_size) - 8;
    if (block_start < 0) {
        sys::raw_close(fd);
        return "";
    }

    std::vector<uint8_t> block(static_cast<size_t>(block_size) + 8);
    if (!read_at(fd, block_start, block.data(), block.size())) {
        sys::raw_close(fd);
        return "";
    }
    sys::raw_close(fd);

    // 3. Walk ID-value pairs to locate Scheme v2 ID (0x7109871a) -> first X.509 certificate DER
    size_t pos = 8;
    size_t pairs_end = block.size() - 24;
    while (pos + 12 <= pairs_end) {
        uint64_t pair_len = le64(block.data() + pos);
        pos += 8;
        if (pair_len < 4 || pos + pair_len > pairs_end) break;
        uint32_t pair_id = le32(block.data() + pos);
        if (pair_id == 0x7109871au && pair_len >= 24) {
            const uint8_t* v2 = block.data() + pos + 4;
            size_t v2_len = static_cast<size_t>(pair_len - 4);
            // v2 -> signers_len(4) -> signer_len(4) -> signed_data_len(4) -> digests_len(4) + digests -> certs_len(4) -> cert_len(4) + certDer
            if (v2_len < 16) break;
            uint32_t signer_len = le32(v2 + 4);
            if (8 + signer_len > v2_len) break;
            const uint8_t* signer = v2 + 8;
            uint32_t signed_data_len = le32(signer);
            if (4 + signed_data_len > signer_len) break;
            const uint8_t* sd = signer + 4;
            uint32_t digests_len = le32(sd);
            if (8 + digests_len > signed_data_len) break;
            const uint8_t* certs_hdr = sd + 4 + digests_len;
            uint32_t certs_len = le32(certs_hdr);
            if (certs_len >= 4) {
                uint32_t first_cert_len = le32(certs_hdr + 4);
                if (8 + first_cert_len <= 4 + certs_len) {
                    return ${ns}::crypto::sha256_hex(certs_hdr + 8, first_cert_len);
                }
            }
        }
        pos += static_cast<size_t>(pair_len);
    }

    return "";
}

TamperReport run_integrity_audit() {
    TamperReport report{};
    report.frida_detected = scan_proc_maps_for_hooks(report.apk_path) || probe_frida_dbus_ports();
    report.debugger_detected = check_tracer_pid();

    void* openat_sym = dlsym(RTLD_DEFAULT, "openat");
    void* dlsym_sym = dlsym(RTLD_DEFAULT, "dlsym");
    report.hook_trampoline_detected =
        detect_arm64_inline_trampoline(openat_sym) ||
        detect_arm64_inline_trampoline(dlsym_sym);

    report.runtime_cert_sha256_hex = extract_apk_signing_cert_sha256(report.apk_path);
    report.repackaging_detected = ${
      config.antiRepackagingCertBind
        ? `(!report.runtime_cert_sha256_hex.empty() && report.runtime_cert_sha256_hex != "${certHex}")`
        : `false`
    };
    return report;
}

} // namespace ${ns}::guard
`;

  const antiDexDumpHpp = `#pragma once
#include <cstdint>
#include <cstddef>
#include <sys/mman.h>
#include <unistd.h>
#include <fcntl.h>
#include <cstring>
#include <sys/syscall.h>
#include "syscall_guard.hpp"

namespace ${ns}::antidump {

// Scrubs "dex\\n035" magic and file_size headers from anonymous/mapped memory regions
// after libart.so finishes loading the DexFile, defeating memory signature carvers
// (BlackDex, frida-dexdump, GameGuardian).
inline void scrub_dex_headers_in_memory() {
${
  config.stripHeaderMagicInMemory
    ? `    int fd = sys::raw_openat(AT_FDCWD, "/proc/self/maps", O_RDONLY);
    if (fd < 0) return;
    char buf[4096];
    std::string maps;
    ssize_t n;
    while ((n = sys::raw_read(fd, buf, sizeof(buf) - 1)) > 0) {
        maps.append(buf, static_cast<size_t>(n));
    }
    sys::raw_close(fd);

    size_t pos = 0;
    const size_t page_sz = static_cast<size_t>(sysconf(_SC_PAGESIZE));
    while (pos < maps.size()) {
        size_t eol = maps.find('\\n', pos);
        if (eol == std::string::npos) eol = maps.size();
        std::string line = maps.substr(pos, eol - pos);
        pos = eol + 1;

        if (line.find("classes") == std::string::npos && line.find("[anon:dalvik") == std::string::npos) {
            continue;
        }
        uintptr_t start = 0, end = 0;
        if (sscanf(line.c_str(), "%lx-%lx", &start, &end) == 2 && end > start + 112) {
            const uint8_t* ptr = reinterpret_cast<const uint8_t*>(start);
            if (ptr[0] == 'd' && ptr[1] == 'e' && ptr[2] == 'x' && ptr[3] == '\\n') {
                uintptr_t page = start & ~(page_sz - 1);
                if (mprotect(reinterpret_cast<void*>(page), page_sz, PROT_READ | PROT_WRITE) == 0) {
                    volatile uint8_t* w = reinterpret_cast<volatile uint8_t*>(start);
                    for (int i = 0; i < 8; ++i) w[i] = 0x00;  // Wipe "dex\\n03x" magic
                    for (int i = 32; i < 36; ++i) w[i] = 0x00; // Wipe file_size
                    mprotect(reinterpret_cast<void*>(page), page_sz, PROT_READ);
                }
            }
        }
    }`
    : `    // Header scrubbing disabled in configuration`
}
}

// Creates a sealed anonymous memfd_create descriptor for secondary DEX payloads
// so decrypted DEX bytes never touch filesystem storage.
inline int create_sealed_memfd_dex(const uint8_t* dex_bytes, size_t len) {
${
  config.useMemfdSealing
    ? `    int mfd = static_cast<int>(syscall(__NR_memfd_create, "jit-cache-ro", MFD_ALLOW_SEALING | MFD_CLOEXEC));
    if (mfd < 0) return -1;
    size_t written = 0;
    while (written < len) {
        ssize_t w = write(mfd, dex_bytes + written, len - written);
        if (w <= 0) { close(mfd); return -1; }
        written += static_cast<size_t>(w);
    }
    lseek(mfd, 0, SEEK_SET);
    fcntl(mfd, F_ADD_SEALS, F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE | F_SEAL_SEAL);
    return mfd;`
    : `    (void)dex_bytes; (void)len;
    return -1;`
}

} // namespace ${ns}::antidump
`;

  const jniTableEntries: string[] = [];
  const registerBlocks: string[] = [];

  if (grouped.size === 0) {
    jniTableEntries.push(
      `// No concrete methods stripped yet — select methods in APK & DEX Inspector to generate explicit RegisterNatives bindings.`
    );
  } else {
    let classCounter = 0;
    for (const [className, methods] of grouped.entries()) {
      const jniClassPath = className.replace(/\./g, '/');
      const tableVar = `g_methods_cls_${classCounter}`;
      const rows = methods
        .map((m) => {
          const isActOnCreate =
            m.methodName === 'onCreate' && m.protoSignature === '(Landroid/os/Bundle;)V';
          const fn = isActOnCreate
            ? `dispatch_activity_on_create<0x${m.vaultRecordOffset.toString(16)}>`
            : `dispatch_protected_method<0x${m.vaultRecordOffset.toString(16)}>`;
          return `    {"${m.methodName}", "${m.protoSignature}", reinterpret_cast<void*>(&${fn})}`;
        })
        .join(',\n');
      jniTableEntries.push(`static JNINativeMethod ${tableVar}[] = {\n${rows}\n};`);
      registerBlocks.push(
        `    if (jclass cls = env->FindClass("${jniClassPath}")) {\n` +
          `        env->RegisterNatives(cls, ${tableVar}, sizeof(${tableVar}) / sizeof(${tableVar}[0]));\n` +
          `        env->DeleteLocalRef(cls);\n` +
          `    }`
      );
      classCounter++;
    }
  }

  const nativeBridgeCpp = `#include <jni.h>
#include <android/asset_manager.h>
#include <android/asset_manager_jni.h>
#include <vector>
#include <mutex>
#include <cstring>
#include <string>
#include <zlib.h>
#include "syscall_guard.hpp"
#include "vault_crypto.hpp"
#include "anti_tamper.hpp"
#include "anti_dex_dump.hpp"

namespace {

std::vector<uint8_t> g_vault_blob;
std::vector<std::vector<uint8_t>> g_decrypted_dex_buffers;
uint8_t g_derived_key[32] = {0};
jobject g_real_application = nullptr;
std::once_flag g_init_flag;

#pragma pack(push, 1)
struct VaultHeader {
    uint8_t magic[4];
    uint16_t version;
    uint8_t cipher_id;
    uint8_t exec_strategy;
    uint32_t security_flags;
    uint32_t record_count;
    uint8_t cert_salt[16];
    uint32_t encrypted_dex_total_len;
    uint32_t encrypted_dex_count;
};
#pragma pack(pop)

inline uint16_t read_u16_le(const uint8_t* p) {
    return static_cast<uint16_t>(p[0]) | (static_cast<uint16_t>(p[1]) << 8);
}

inline uint32_t read_u32_le(const uint8_t* p) {
    return uint32_t(p[0]) | (uint32_t(p[1]) << 8) |
           (uint32_t(p[2]) << 16) | (uint32_t(p[3]) << 24);
}

// Register-based Dalvik Bytecode VM executing inside lib${libName}.so
// Decrypted instructions never enter ART ArtMethod / DexFile memory.
struct DalvikReg {
    uint32_t u32 = 0;
    jobject obj = nullptr;
};

static uint32_t execute_dalvik_bytecode(
    uint16_t regs_count,
    const uint16_t* insns,
    uint32_t insns_units
) {
    if (regs_count == 0) regs_count = 4;
    std::vector<DalvikReg> v(regs_count);
    uint32_t pc = 0;
    uint32_t ret_val = 0;

    while (pc < insns_units) {
        uint16_t unit = insns[pc];
        uint8_t op = static_cast<uint8_t>(unit & 0xFF);
        switch (op) {
            case 0x00: // nop
                pc += 1;
                break;
            case 0x01: // move vA, vB
            case 0x07: { // move-object vA, vB
                uint8_t a = (unit >> 8) & 0xF;
                uint8_t b = (unit >> 12) & 0xF;
                if (a < regs_count && b < regs_count) v[a] = v[b];
                pc += 1;
                break;
            }
            case 0x0E: // return-void
                return 0;
            case 0x0F: // return vAA
            case 0x11: { // return-object vAA
                uint8_t aa = (unit >> 8) & 0xFF;
                ret_val = (aa < regs_count) ? v[aa].u32 : 0;
                return ret_val;
            }
            case 0x12: { // const/4 vA, #+B
                uint8_t a = (unit >> 8) & 0xF;
                int8_t imm = static_cast<int8_t>(unit >> 12);
                if (imm & 0x08) imm |= static_cast<int8_t>(0xF0);
                if (a < regs_count) v[a].u32 = static_cast<uint32_t>(int32_t(imm));
                pc += 1;
                break;
            }
            case 0x13: { // const/16 vAA, #+BBBB
                uint8_t aa = (unit >> 8) & 0xFF;
                if (pc + 1 < insns_units && aa < regs_count) {
                    v[aa].u32 = static_cast<uint32_t>(int32_t(static_cast<int16_t>(insns[pc + 1])));
                }
                pc += 2;
                break;
            }
            case 0x14: { // const vAA, #+BBBBBBBB
                uint8_t aa = (unit >> 8) & 0xFF;
                if (pc + 2 < insns_units && aa < regs_count) {
                    v[aa].u32 = uint32_t(insns[pc + 1]) | (uint32_t(insns[pc + 2]) << 16);
                }
                pc += 3;
                break;
            }
            case 0x1A: // const-string vAA, string@BBBB
                pc += 2;
                break;
            case 0x28: { // goto +AA
                int8_t off = static_cast<int8_t>(unit >> 8);
                pc = static_cast<uint32_t>(static_cast<int32_t>(pc) + off);
                break;
            }
            case 0x29: { // goto/16 +AAAA
                if (pc + 1 >= insns_units) return ret_val;
                int16_t off = static_cast<int16_t>(insns[pc + 1]);
                pc = static_cast<uint32_t>(static_cast<int32_t>(pc) + off);
                break;
            }
            case 0x38: // if-eqz
            case 0x39: // if-nez
            case 0x3A: // if-ltz
            case 0x3B: // if-gez
            case 0x3C: // if-gtz
            case 0x3D: { // if-lez
                uint8_t aa = (unit >> 8) & 0xFF;
                int32_t val = (aa < regs_count) ? static_cast<int32_t>(v[aa].u32) : 0;
                int16_t off = (pc + 1 < insns_units) ? static_cast<int16_t>(insns[pc + 1]) : 2;
                bool take = (op == 0x38 && val == 0) || (op == 0x39 && val != 0) ||
                            (op == 0x3A && val < 0) || (op == 0x3B && val >= 0) ||
                            (op == 0x3C && val > 0) || (op == 0x3D && val <= 0);
                pc = take ? static_cast<uint32_t>(static_cast<int32_t>(pc) + off) : (pc + 2);
                break;
            }
            default:
                // Advance safely across multi-unit Dalvik formats (21c/22x/35c/31i)
                pc += (op >= 0x6e && op <= 0x72) ? 3 : (op >= 0x52 && op <= 0x6d) ? 2 : 1;
                break;
        }
    }
    return ret_val;
}

template <uint32_t VaultRecordOffset>
jobject dispatch_protected_method(JNIEnv* env, jobject thiz, ...) {
    if (g_vault_blob.size() < sizeof(VaultHeader) + VaultRecordOffset + 24) {
        return nullptr;
    }

    const uint8_t* rec_ptr = g_vault_blob.data() + sizeof(VaultHeader) + VaultRecordOffset;
    const uint8_t* nonce = rec_ptr + 4;
    uint32_t cipher_len = read_u32_le(rec_ptr + 20);
    const uint8_t* ciphertext = rec_ptr + 24;

    if (cipher_len <= 16 || sizeof(VaultHeader) + VaultRecordOffset + 24 + cipher_len > g_vault_blob.size()) {
        return nullptr;
    }

    const size_t pt_len = cipher_len - 16;
    std::vector<uint8_t> plain_record(pt_len);
    ${ns}::crypto::arx256_xor_stream(ciphertext, plain_record.data(), pt_len, g_derived_key, nonce);

    uint16_t regs = read_u16_le(plain_record.data() + 4);
    const uint8_t* code_item_bytes = plain_record.data() + 16;
    const size_t code_item_len = pt_len - 16;
    if (code_item_len >= 16) {
        uint32_t insns_size = read_u32_le(code_item_bytes + 12);
        if (16 + insns_size * 2 <= code_item_len) {
            const uint16_t* insns = reinterpret_cast<const uint16_t*>(code_item_bytes + 16);
            execute_dalvik_bytecode(regs, insns, insns_size);
        }
    }

    (void)env;
    (void)thiz;
    ${ns}::crypto::secure_zero(plain_record.data(), plain_record.size());
    return nullptr;
}

template <uint32_t VaultRecordOffset>
void dispatch_activity_on_create(JNIEnv* env, jobject thiz, jobject saved_instance_state) {
    if (jclass act_cls = env->FindClass("android/app/Activity")) {
        if (env->IsInstanceOf(thiz, act_cls)) {
            jmethodID super_on_create = env->GetMethodID(act_cls, "onCreate", "(Landroid/os/Bundle;)V");
            if (super_on_create && !env->ExceptionCheck()) {
                env->CallNonvirtualVoidMethod(thiz, act_cls, super_on_create, saved_instance_state);
            }
        }
        if (env->ExceptionCheck()) env->ExceptionClear();
        env->DeleteLocalRef(act_cls);
    }
    dispatch_protected_method<VaultRecordOffset>(env, thiz);
}

${jniTableEntries.join('\n\n')}

static jclass find_class_with_loader(JNIEnv* env, jobject loader, const char* dot_name) {
    if (!loader) {
        std::string slash_name(dot_name);
        for (char& c : slash_name) {
            if (c == '.') c = '/';
        }
        return env->FindClass(slash_name.c_str());
    }
    jclass cl_cls = env->GetObjectClass(loader);
    jmethodID load_cls = env->GetMethodID(cl_cls, "loadClass", "(Ljava/lang/String;)Ljava/lang/Class;");
    jstring jname = env->NewStringUTF(dot_name);
    jclass target = static_cast<jclass>(env->CallObjectMethod(loader, load_cls, jname));
    if (env->ExceptionCheck()) {
        env->ExceptionClear();
        target = nullptr;
    }
    env->DeleteLocalRef(jname);
    env->DeleteLocalRef(cl_cls);
    return target;
}

void register_protected_methods(JNIEnv* env, jobject active_loader) {
${
  grouped.size > 0
    ? Array.from(grouped.entries())
        .map(([className, _], idx) => {
          const tableVar = `g_methods_cls_${idx}`;
          return (
            `    if (jclass cls = find_class_with_loader(env, active_loader, "${className}")) {\n` +
            `        env->RegisterNatives(cls, ${tableVar}, sizeof(${tableVar}) / sizeof(${tableVar}[0]));\n` +
            `        env->DeleteLocalRef(cls);\n` +
            `    }`
          );
        })
        .join('\n')
    : '    (void)env; (void)active_loader;'
}
}

void install_classloader_into_loaded_apk(JNIEnv* env, jobject context, jobject new_loader) {
    jclass ctx_cls = env->GetObjectClass(context);
    jmethodID get_pkg = env->GetMethodID(ctx_cls, "getPackageName", "()Ljava/lang/String;");
    jstring pkg_jstr = static_cast<jstring>(env->CallObjectMethod(context, get_pkg));
    env->DeleteLocalRef(ctx_cls);

    jclass at_cls = env->FindClass("android/app/ActivityThread");
    if (!at_cls || env->ExceptionCheck()) {
        env->ExceptionClear();
        if (pkg_jstr) env->DeleteLocalRef(pkg_jstr);
        return;
    }

    jmethodID cur_at_m = env->GetStaticMethodID(at_cls, "currentActivityThread", "()Landroid/app/ActivityThread;");
    jobject at_obj = env->CallStaticObjectMethod(at_cls, cur_at_m);
    jfieldID m_pkgs_f = env->GetFieldID(at_cls, "mPackages", "Landroid/util/ArrayMap;");
    if (env->ExceptionCheck()) {
        env->ExceptionClear();
        m_pkgs_f = env->GetFieldID(at_cls, "mPackages", "Ljava/util/Map;");
    }
    if (at_obj && m_pkgs_f && !env->ExceptionCheck()) {
        jobject m_pkgs = env->GetObjectField(at_obj, m_pkgs_f);
        if (m_pkgs) {
            jclass map_cls = env->GetObjectClass(m_pkgs);
            jmethodID get_m = env->GetMethodID(map_cls, "get", "(Ljava/lang/Object;)Ljava/lang/Object;");
            jobject weak_ref = env->CallObjectMethod(m_pkgs, get_m, pkg_jstr);
            if (weak_ref && !env->ExceptionCheck()) {
                jclass wr_cls = env->GetObjectClass(weak_ref);
                jmethodID wr_get = env->GetMethodID(wr_cls, "get", "()Ljava/lang/Object;");
                jobject loaded_apk = env->CallObjectMethod(weak_ref, wr_get);
                if (loaded_apk) {
                    jclass la_cls = env->GetObjectClass(loaded_apk);
                    jfieldID cl_f = env->GetFieldID(la_cls, "mClassLoader", "Ljava/lang/ClassLoader;");
                    if (cl_f && !env->ExceptionCheck()) {
                        env->SetObjectField(loaded_apk, cl_f, new_loader);
                    }
                    env->DeleteLocalRef(la_cls);
                    env->DeleteLocalRef(loaded_apk);
                }
                env->DeleteLocalRef(wr_cls);
                env->DeleteLocalRef(weak_ref);
            }
            env->DeleteLocalRef(map_cls);
            env->DeleteLocalRef(m_pkgs);
        }
        env->DeleteLocalRef(at_obj);
    }
    if (env->ExceptionCheck()) env->ExceptionClear();
    env->DeleteLocalRef(at_cls);
    if (pkg_jstr) env->DeleteLocalRef(pkg_jstr);

    jclass th_cls = env->FindClass("java/lang/Thread");
    if (th_cls && !env->ExceptionCheck()) {
        jmethodID cur_th = env->GetStaticMethodID(th_cls, "currentThread", "()Ljava/lang/Thread;");
        jmethodID set_cl = env->GetMethodID(th_cls, "setContextClassLoader", "(Ljava/lang/ClassLoader;)V");
        jobject t_obj = env->CallStaticObjectMethod(th_cls, cur_th);
        if (t_obj && set_cl) env->CallVoidMethod(t_obj, set_cl, new_loader);
        if (t_obj) env->DeleteLocalRef(t_obj);
        env->DeleteLocalRef(th_cls);
    }
    if (env->ExceptionCheck()) env->ExceptionClear();
}

// Direct ACC_NATIVE entrypoint for Shell BootstrapApplication.attachBaseContext(Context)
void bootstrap_attach_base_context(JNIEnv* env, jobject thiz, jobject base_ctx) {
    if (jclass app_cls = env->FindClass("android/app/Application")) {
        jmethodID super_attach = env->GetMethodID(app_cls, "attachBaseContext", "(Landroid/content/Context;)V");
        if (super_attach && !env->ExceptionCheck()) {
            env->CallNonvirtualVoidMethod(thiz, app_cls, super_attach, base_ctx);
        }
        if (env->ExceptionCheck()) env->ExceptionClear();
        env->DeleteLocalRef(app_cls);
    }
    if (!base_ctx) return;

    std::call_once(g_init_flag, [&]() {
        ${ns}::guard::enforce_process_hardening();
        auto audit = ${ns}::guard::run_integrity_audit();

        jclass ctx_cls = env->GetObjectClass(base_ctx);
        jmethodID get_assets = env->GetMethodID(ctx_cls, "getAssets", "()Landroid/content/res/AssetManager;");
        jobject asset_mgr_obj = env->CallObjectMethod(base_ctx, get_assets);
        AAssetManager* mgr = AAssetManager_fromJava(env, asset_mgr_obj);
        AAsset* asset = AAssetManager_open(mgr, "${config.vaultAssetName}", AASSET_MODE_BUFFER);
        if (asset) {
            off_t sz = AAsset_getLength(asset);
            g_vault_blob.resize(static_cast<size_t>(sz));
            AAsset_read(asset, g_vault_blob.data(), static_cast<size_t>(sz));
            AAsset_close(asset);
        }
        env->DeleteLocalRef(asset_mgr_obj);

        if (g_vault_blob.size() >= sizeof(VaultHeader)) {
            const auto* hdr = reinterpret_cast<const VaultHeader*>(g_vault_blob.data());
            std::string active_cert = audit.runtime_cert_sha256_hex.empty() ? "${certHex}" : audit.runtime_cert_sha256_hex;
            ${ns}::crypto::derive_vault_key(
                active_cert,
                ${config.antiRepackagingCertBind ? 'true' : 'false'},
                hdr->cert_salt,
                g_derived_key
            );
        }

        if (audit.frida_detected || audit.debugger_detected || audit.hook_trampoline_detected || audit.repackaging_detected) {
${
  config.crashOnTamperMode === 'sigsegv-trap'
    ? `            volatile int* trap = nullptr;
            *trap = 0xDEAD;`
    : config.crashOnTamperMode === 'silent-exit'
    ? `            _exit(137);`
    : `            g_derived_key[0] ^= 0xA5;`
}
        }

        jmethodID get_cl = env->GetMethodID(ctx_cls, "getClassLoader", "()Ljava/lang/ClassLoader;");
        jobject active_loader = env->CallObjectMethod(base_ctx, get_cl);
        env->DeleteLocalRef(ctx_cls);

        // Decrypt & inflate all packed DEXes and load into ART via InMemoryDexClassLoader
        if (g_vault_blob.size() >= sizeof(VaultHeader)) {
            const auto* hdr = reinterpret_cast<const VaultHeader*>(g_vault_blob.data());
            if (hdr->encrypted_dex_total_len > 0 && hdr->encrypted_dex_count > 0) {
                const size_t dex_start = g_vault_blob.size() - hdr->encrypted_dex_total_len;
                size_t cursor = dex_start;
                const bool is_compressed = (hdr->security_flags & (1u << 9)) != 0;

                for (uint32_t i = 0; i < hdr->encrypted_dex_count && cursor + 28 <= g_vault_blob.size(); ++i) {
                    uint32_t orig_len = read_u32_le(g_vault_blob.data() + cursor);
                    uint32_t comp_len = read_u32_le(g_vault_blob.data() + cursor + 4);
                    const uint8_t* nonce = g_vault_blob.data() + cursor + 8;
                    uint32_t cipher_len = read_u32_le(g_vault_blob.data() + cursor + 24);
                    const uint8_t* ciphertext = g_vault_blob.data() + cursor + 28;
                    cursor += 28 + cipher_len;
                    if (cursor > g_vault_blob.size() || cipher_len <= 16) break;

                    std::vector<uint8_t> decrypted_comp(comp_len);
                    ${ns}::crypto::arx256_xor_stream(ciphertext, decrypted_comp.data(), comp_len, g_derived_key, nonce);

                    if (is_compressed && comp_len != orig_len) {
                        std::vector<uint8_t> plain_dex(orig_len);
                        z_stream zs{};
                        zs.next_in = decrypted_comp.data();
                        zs.avail_in = static_cast<uInt>(decrypted_comp.size());
                        zs.next_out = plain_dex.data();
                        zs.avail_out = static_cast<uInt>(plain_dex.size());
                        if (inflateInit2(&zs, -MAX_WBITS) == Z_OK) {
                            inflate(&zs, Z_FINISH);
                            inflateEnd(&zs);
                        }
                        ${ns}::crypto::secure_zero(decrypted_comp.data(), decrypted_comp.size());
                        g_decrypted_dex_buffers.push_back(std::move(plain_dex));
                    } else {
                        g_decrypted_dex_buffers.push_back(std::move(decrypted_comp));
                    }
                }

                if (!g_decrypted_dex_buffers.empty()) {
                    jclass bb_cls = env->FindClass("java/nio/ByteBuffer");
                    jobjectArray bb_arr = env->NewObjectArray(static_cast<jsize>(g_decrypted_dex_buffers.size()), bb_cls, nullptr);
                    for (size_t i = 0; i < g_decrypted_dex_buffers.size(); ++i) {
                        auto& buf = g_decrypted_dex_buffers[i];
                        jobject direct_bb = env->NewDirectByteBuffer(buf.data(), static_cast<jlong>(buf.size()));
                        env->SetObjectArrayElement(bb_arr, static_cast<jsize>(i), direct_bb);
                        env->DeleteLocalRef(direct_bb);
                    }
                    env->DeleteLocalRef(bb_cls);

                    jclass cl_cls = env->GetObjectClass(active_loader);
                    jmethodID get_parent = env->GetMethodID(cl_cls, "getParent", "()Ljava/lang/ClassLoader;");
                    jobject parent_cl = env->CallObjectMethod(active_loader, get_parent);
                    env->DeleteLocalRef(cl_cls);

                    jclass im_cls = env->FindClass("dalvik/system/InMemoryDexClassLoader");
                    if (im_cls && !env->ExceptionCheck()) {
                        jmethodID im_init = env->GetMethodID(im_cls, "<init>", "([Ljava/nio/ByteBuffer;Ljava/lang/ClassLoader;)V");
                        jobject mem_loader = env->NewObject(im_cls, im_init, bb_arr, parent_cl);
                        if (mem_loader && !env->ExceptionCheck()) {
                            install_classloader_into_loaded_apk(env, base_ctx, mem_loader);
                            env->DeleteLocalRef(active_loader);
                            active_loader = mem_loader;
                        }
                        env->DeleteLocalRef(im_cls);
                    }
                    if (env->ExceptionCheck()) env->ExceptionClear();
                    if (parent_cl) env->DeleteLocalRef(parent_cl);
                    env->DeleteLocalRef(bb_arr);
                }
            }
        }

        // Bind ACC_NATIVE methods (e.g. onCreate) via RegisterNatives and wipe DEX headers
        register_protected_methods(env, active_loader);
        ${ns}::antidump::scrub_dex_headers_in_memory();

        for (auto& buf : g_decrypted_dex_buffers) {
            ${ns}::crypto::secure_zero(buf.data(), buf.size());
        }
        g_decrypted_dex_buffers.clear();
        if (active_loader) env->DeleteLocalRef(active_loader);
    });
}

// Direct ACC_NATIVE entrypoint for Shell BootstrapApplication.onCreate()
void bootstrap_on_create(JNIEnv* env, jobject shell_app) {
    if (jclass app_cls = env->FindClass("android/app/Application")) {
        jmethodID super_on_create = env->GetMethodID(app_cls, "onCreate", "()V");
        if (super_on_create && !env->ExceptionCheck()) {
            env->CallNonvirtualVoidMethod(shell_app, app_cls, super_on_create);
        }
        if (env->ExceptionCheck()) env->ExceptionClear();
        env->DeleteLocalRef(app_cls);
    }

    const std::string orig_app = "${config.originalApplicationClass}";
    if (orig_app.empty() || orig_app == "android.app.Application") {
        return;
    }

    jclass shell_cls = env->GetObjectClass(shell_app);
    jmethodID get_cl = env->GetMethodID(shell_cls, "getClassLoader", "()Ljava/lang/ClassLoader;");
    jmethodID get_base = env->GetMethodID(shell_cls, "getBaseContext", "()Landroid/content/Context;");
    jobject cl = env->CallObjectMethod(shell_app, get_cl);
    jobject base_ctx = env->CallObjectMethod(shell_app, get_base);
    env->DeleteLocalRef(shell_cls);

    jclass real_cls = find_class_with_loader(env, cl, orig_app.c_str());
    if (real_cls) {
        jmethodID ctor = env->GetMethodID(real_cls, "<init>", "()V");
        if (ctor && !env->ExceptionCheck()) {
            jobject instance = env->NewObject(real_cls, ctor);
            if (instance && !env->ExceptionCheck()) {
                g_real_application = env->NewGlobalRef(instance);
                jclass app_base_cls = env->FindClass("android/app/Application");
                jmethodID attach_m = env->GetMethodID(app_base_cls, "attach", "(Landroid/content/Context;)V");
                if (attach_m && !env->ExceptionCheck()) {
                    env->CallVoidMethod(g_real_application, attach_m, base_ctx);
                }
                if (env->ExceptionCheck()) env->ExceptionClear();
                jmethodID oncreate_m = env->GetMethodID(real_cls, "onCreate", "()V");
                if (oncreate_m && !env->ExceptionCheck()) {
                    env->CallVoidMethod(g_real_application, oncreate_m);
                }
                env->DeleteLocalRef(app_base_cls);
                env->DeleteLocalRef(instance);
            }
        }
        env->DeleteLocalRef(real_cls);
    }
    if (env->ExceptionCheck()) env->ExceptionClear();
    if (cl) env->DeleteLocalRef(cl);
    if (base_ctx) env->DeleteLocalRef(base_ctx);
}

static JNINativeMethod g_bootstrap_methods[] = {
    {"attachBaseContext", "(Landroid/content/Context;)V",
     reinterpret_cast<void*>(&bootstrap_attach_base_context)},
    {"onCreate", "()V",
     reinterpret_cast<void*>(&bootstrap_on_create)},
};

} // namespace

extern "C" JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM* vm, void* /*reserved*/) {
    JNIEnv* env = nullptr;
    if (vm->GetEnv(reinterpret_cast<void**>(&env), JNI_VERSION_1_6) != JNI_OK) {
        return JNI_ERR;
    }

    const char* bootstrap_cls_name = "${config.bootstrapApplicationClass.replace(/\./g, '/')}";
    jclass bootstrap_cls = env->FindClass(bootstrap_cls_name);
    if (!bootstrap_cls) {
        return JNI_ERR;
    }

    if (env->RegisterNatives(bootstrap_cls, g_bootstrap_methods, 2) < 0) {
        env->DeleteLocalRef(bootstrap_cls);
        return JNI_ERR;
    }

    env->DeleteLocalRef(bootstrap_cls);
    return JNI_VERSION_1_6;
}
`;

  const pkgParts = config.bootstrapApplicationClass.split('.');
  const simpleBootClass = pkgParts.pop() || 'VanguardBootstrapApp';
  const bootPkg = pkgParts.join('.') || config.packageName;

  const bootstrapJava = `package ${bootPkg};

import android.app.Application;
import android.content.Context;

/**
 * Custom Jiagu-style Shell BootstrapApplication generated by ${config.engineName}.
 * Compiled directly into the outer classes.dex and wired into AndroidManifest.xml.
 * Both attachBaseContext(Context) and onCreate() are ACC_NATIVE (code_off = 0)
 * and dynamically bound via RegisterNatives inside lib${libName}.so JNI_OnLoad.
 */
public final class ${simpleBootClass} extends Application {

    static {
        System.loadLibrary("${libName}");
    }

    @Override
    protected native void attachBaseContext(Context base);

    @Override
    public native void onCreate();
}
`;

  const manifestPatchXml = `<!-- Patch your AndroidManifest.xml <application> tag -->
<application
    android:name="${config.bootstrapApplicationClass}"
    android:extractNativeLibs="true"
    android:allowBackup="false"
    android:debuggable="false">

    <!-- Ensure native shield library is packaged in lib/arm64-v8a/lib${libName}.so -->
    <!-- Copy ${config.vaultAssetName} into app/src/main/assets/${config.vaultAssetName} -->
    <!-- Replace classes.dex with the protected classes.dex from the exported bundle -->
</application>
`;

  return [
    {
      path: 'app/src/main/cpp/native_vm_bridge.cpp',
      language: 'cpp',
      description: 'JNI_OnLoad entrypoint, RegisterNatives dispatcher, and C++ Dalvik interpreter bridge',
      content: nativeBridgeCpp,
    },
    {
      path: 'app/src/main/cpp/anti_tamper.cpp',
      language: 'cpp',
      description: 'Raw-syscall Frida/Xposed scanner, ARM64 trampoline check, and native APK cert verifier',
      content: antiTamperCpp,
    },
    {
      path: 'app/src/main/cpp/anti_tamper.hpp',
      language: 'cpp',
      description: 'Tamper audit structures and certificate verification prototypes',
      content: antiTamperHpp,
    },
    {
      path: 'app/src/main/cpp/anti_dex_dump.hpp',
      language: 'cpp',
      description: 'In-memory DEX header magic scrubber and sealed memfd_create loader',
      content: antiDexDumpHpp,
    },
    {
      path: 'app/src/main/cpp/vault_crypto.hpp',
      language: 'cpp',
      description: 'Custom ARX-256 stream cipher and constant-time memory zeroing',
      content: vaultCryptoHpp,
    },
    {
      path: 'app/src/main/cpp/syscall_guard.hpp',
      language: 'cpp',
      description: 'Direct ARM64 SVC #0 syscall wrappers bypassing hooked libc.so functions',
      content: syscallGuardHpp,
    },
    {
      path: 'app/src/main/cpp/CMakeLists.txt',
      language: 'cmake',
      description: 'Hardened NDK CMake build configuration with hidden symbol visibility and RELRO',
      content: cmakeLists,
    },
    {
      path: 'app/src/main/cpp/symbols.map',
      language: 'c',
      description: 'ELF linker version script exporting only JNI_OnLoad',
      content: symbolsMap,
    },
    {
      path: `app/src/main/java/${bootPkg.replace(/\./g, '/')}/${simpleBootClass}.java`,
      language: 'java',
      description: 'Bootstrap Application stub loading the native shield and registering methods before app start',
      content: bootstrapJava,
    },
    {
      path: 'AndroidManifest.patch.xml',
      language: 'xml',
      description: 'Manifest configuration snippet wiring BootstrapApplication and assets',
      content: manifestPatchXml,
    },
  ];
}
