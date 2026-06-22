/* ============================================================================
 * skinny_complete.c
 * SKINNY-128 with full tests (Avalanche, Key Avalanche, Runtime, Decryption)
 * Based on official rweather/skinny-c implementation
 * ============================================================================
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <time.h>

/* ----------------------------------------------------------------------------
 * Platform detection (from rweather)
 * ------------------------------------------------------------------------- */
#if defined(__WORDSIZE) && __WORDSIZE == 64
#define SKINNY_64BIT 1
#else
#define SKINNY_64BIT 0
#endif

#if defined(__x86_64) || defined(__x86_64__) || defined(__i386) || defined(__i386__) || defined(__arm) || defined(__arm__)
#define SKINNY_LITTLE_ENDIAN 1
#else
#define SKINNY_LITTLE_ENDIAN 0
#endif

#define STATIC_INLINE static inline

/* ----------------------------------------------------------------------------
 * Endian-safe I/O
 * ------------------------------------------------------------------------- */
#define READ_BYTE(ptr,offset) \
    ((uint32_t)(((const uint8_t *)(ptr))[(offset)]))

#define READ_WORD32(ptr, offset) \
    (((uint32_t)(((const uint8_t *)(ptr))[(offset)])) | \
     (((uint32_t)(((const uint8_t *)(ptr))[(offset) + 1])) << 8) | \
     (((uint32_t)(((const uint8_t *)(ptr))[(offset) + 2])) << 16) | \
     (((uint32_t)(((const uint8_t *)(ptr))[(offset) + 3])) << 24))

#define WRITE_WORD32(ptr, offset, value) \
    (((uint8_t *)(ptr))[(offset)] = (uint8_t)(value), \
     ((uint8_t *)(ptr))[(offset) + 1] = (uint8_t)((value) >> 8), \
     ((uint8_t *)(ptr))[(offset) + 2] = (uint8_t)((value) >> 16), \
     ((uint8_t *)(ptr))[(offset) + 3] = (uint8_t)((value) >> 24))

/* ----------------------------------------------------------------------------
 * Public API types
 * ------------------------------------------------------------------------- */
#define SKINNY128_BLOCK_SIZE 16
#define SKINNY128_MAX_ROUNDS 56

typedef union {
    uint32_t row[4];
    uint64_t lrow[2];
} Skinny128Cells_t;

typedef union {
    uint32_t row[2];
    uint64_t lrow;
} Skinny128HalfCells_t;

typedef struct {
    unsigned rounds;
    Skinny128HalfCells_t schedule[SKINNY128_MAX_ROUNDS];
} Skinny128Key_t;

/* ----------------------------------------------------------------------------
 * Core functions: LFSR, S-box, permutation (from rweather)
 * ------------------------------------------------------------------------- */
STATIC_INLINE uint64_t skinny128_LFSR2(uint64_t x) {
    return ((x << 1) & 0xFEFEFEFEFEFEFEFEULL) ^
           (((x >> 7) ^ (x >> 5)) & 0x0101010101010101ULL);
}
STATIC_INLINE uint64_t skinny128_LFSR3(uint64_t x) {
    return ((x >> 1) & 0x7F7F7F7F7F7F7F7FULL) ^
           (((x << 7) ^ (x << 1)) & 0x8080808080808080ULL);
}
STATIC_INLINE uint32_t skinny128_LFSR2_32(uint32_t x) {
    return ((x << 1) & 0xFEFEFEFEU) ^ (((x >> 7) ^ (x >> 5)) & 0x01010101U);
}
STATIC_INLINE uint32_t skinny128_LFSR3_32(uint32_t x) {
    return ((x >> 1) & 0x7F7F7F7FU) ^ (((x << 7) ^ (x << 1)) & 0x80808080U);
}

STATIC_INLINE void skinny128_permute_tk(Skinny128Cells_t *tk) {
#if SKINNY_64BIT && SKINNY_LITTLE_ENDIAN
    uint64_t x = tk->lrow[1];
    uint64_t y;
    tk->lrow[1] = tk->lrow[0];
    y = x & 0xFF0000FF00FF00FFULL;
    tk->lrow[0] = (y << 16) | (y >> 48) |
                  ((x & 0x00000000FF000000ULL) << 32) |
                  ((x & 0x0000FF0000000000ULL) >> 16) |
                  ((x & 0x00FF00000000FF00ULL) >> 8);
#else
    uint32_t row2 = tk->row[2];
    uint32_t row3 = tk->row[3];
    tk->row[2] = tk->row[0];
    tk->row[3] = tk->row[1];
    row3 = (row3 << 16) | (row3 >> 16);
    tk->row[0] = ((row2 >> 8) & 0x000000FFU) |
                 ((row2 << 16) & 0x00FF0000U) |
                 ( row3        & 0xFF00FF00U);
    tk->row[1] = ((row2 >> 16) & 0x000000FFU) |
                  (row2        & 0xFF000000U) |
                 ((row3 << 8) & 0x0000FF00U) |
                 ( row3        & 0x00FF0000U);
#endif
}

STATIC_INLINE uint32_t skinny128_rotate_right(uint32_t x, unsigned count) {
    return (x << count) | (x >> (32 - count));
}

STATIC_INLINE uint64_t skinny128_sbox(uint64_t x) {
    uint64_t y;
    x = ~x;
    x ^= (((x >> 2) & (x >> 3)) & 0x1111111111111111ULL);
    y  = (((x << 5) & (x << 1)) & 0x2020202020202020ULL);
    x ^= (((x << 5) & (x << 4)) & 0x4040404040404040ULL) ^ y;
    y  = (((x << 2) & (x << 1)) & 0x8080808080808080ULL);
    x ^= (((x >> 2) & (x << 1)) & 0x0202020202020202ULL) ^ y;
    y  = (((x >> 5) & (x << 1)) & 0x0404040404040404ULL);
    x ^= (((x >> 1) & (x >> 2)) & 0x0808080808080808ULL) ^ y;
    x = ~x;
    return ((x & 0x0808080808080808ULL) << 1) |
           ((x & 0x3232323232323232ULL) << 2) |
           ((x & 0x0101010101010101ULL) << 5) |
           ((x & 0x8080808080808080ULL) >> 6) |
           ((x & 0x4040404040404040ULL) >> 4) |
           ((x & 0x0404040404040404ULL) >> 2);
}

STATIC_INLINE uint64_t skinny128_inv_sbox(uint64_t x) {
    uint64_t y;
    x = ~x;
    y  = (((x >> 1) & (x >> 3)) & 0x0101010101010101ULL);
    x ^= (((x >> 2) & (x >> 3)) & 0x1010101010101010ULL) ^ y;
    y  = (((x >> 6) & (x >> 1)) & 0x0202020202020202ULL);
    x ^= (((x >> 1) & (x >> 2)) & 0x0808080808080808ULL) ^ y;
    y  = (((x << 2) & (x << 1)) & 0x8080808080808080ULL);
    x ^= (((x >> 1) & (x << 2)) & 0x0404040404040404ULL) ^ y;
    y  = (((x << 5) & (x << 1)) & 0x2020202020202020ULL);
    x ^= (((x << 4) & (x << 5)) & 0x4040404040404040ULL) ^ y;
    x = ~x;
    return ((x & 0x0101010101010101ULL) << 2) |
           ((x & 0x0404040404040404ULL) << 4) |
           ((x & 0x0202020202020202ULL) << 6) |
           ((x & 0x2020202020202020ULL) >> 5) |
           ((x & 0xC8C8C8C8C8C8C8C8ULL) >> 2) |
           ((x & 0x1010101010101010ULL) >> 1);
}

STATIC_INLINE uint32_t skinny128_sbox_32(uint32_t x) {
    uint32_t y;
    x = ~x;
    x ^= (((x >> 2) & (x >> 3)) & 0x11111111U);
    y  = (((x << 5) & (x << 1)) & 0x20202020U);
    x ^= (((x << 5) & (x << 4)) & 0x40404040U) ^ y;
    y  = (((x << 2) & (x << 1)) & 0x80808080U);
    x ^= (((x >> 2) & (x << 1)) & 0x02020202U) ^ y;
    y  = (((x >> 5) & (x << 1)) & 0x04040404U);
    x ^= (((x >> 1) & (x >> 2)) & 0x08080808U) ^ y;
    x = ~x;
    return ((x & 0x08080808U) << 1) |
           ((x & 0x32323232U) << 2) |
           ((x & 0x01010101U) << 5) |
           ((x & 0x80808080U) >> 6) |
           ((x & 0x40404040U) >> 4) |
           ((x & 0x04040404U) >> 2);
}

STATIC_INLINE uint32_t skinny128_inv_sbox_32(uint32_t x) {
    uint32_t y;
    x = ~x;
    y  = (((x >> 1) & (x >> 3)) & 0x01010101U);
    x ^= (((x >> 2) & (x >> 3)) & 0x10101010U) ^ y;
    y  = (((x >> 6) & (x >> 1)) & 0x02020202U);
    x ^= (((x >> 1) & (x >> 2)) & 0x08080808U) ^ y;
    y  = (((x << 2) & (x << 1)) & 0x80808080U);
    x ^= (((x >> 1) & (x << 2)) & 0x04040404U) ^ y;
    y  = (((x << 5) & (x << 1)) & 0x20202020U);
    x ^= (((x << 4) & (x << 5)) & 0x40404040U) ^ y;
    x = ~x;
    return ((x & 0x01010101U) << 2) |
           ((x & 0x04040404U) << 4) |
           ((x & 0x02020202U) << 6) |
           ((x & 0x20202020U) >> 5) |
           ((x & 0xC8C8C8C8U) >> 2) |
           ((x & 0x10101010U) >> 1);
}

/* ----------------------------------------------------------------------------
 * Key schedule (from rweather)
 * ------------------------------------------------------------------------- */
static void skinny128_set_tk1(Skinny128Key_t *ks, const void *key, unsigned key_size, int tweaked) {
    Skinny128Cells_t tk;
    unsigned index;
    uint16_t word;
    uint8_t rc = 0;

    if (key_size >= SKINNY128_BLOCK_SIZE) {
        tk.row[0] = READ_WORD32(key, 0);
        tk.row[1] = READ_WORD32(key, 4);
        tk.row[2] = READ_WORD32(key, 8);
        tk.row[3] = READ_WORD32(key, 12);
    } else {
        for (index = 0; index < key_size; index += 4) {
            if ((index + 4) <= key_size) {
                word = READ_WORD32(key, index);
            } else {
                word = READ_BYTE(key, index);
                if ((index + 1) < key_size) word |= (READ_BYTE(key, index + 1) << 8);
                if ((index + 2) < key_size) word |= (READ_BYTE(key, index + 2) << 16);
            }
            tk.row[index / 4] = word;
        }
    }

    for (index = 0; index < ks->rounds; ++index) {
#if SKINNY_64BIT
        ks->schedule[index].lrow = tk.lrow[0];
#else
        ks->schedule[index].row[0] = tk.row[0];
        ks->schedule[index].row[1] = tk.row[1];
#endif
        rc = (rc << 1) ^ ((rc >> 5) & 0x01) ^ ((rc >> 4) & 0x01) ^ 0x01;
        rc &= 0x3F;
        ks->schedule[index].row[0] ^= (rc & 0x0F);
        ks->schedule[index].row[1] ^= (rc >> 4);
        if (tweaked) ks->schedule[index].row[0] ^= 0x00020000;
        skinny128_permute_tk(&tk);
    }
}

static void skinny128_xor_tk1(Skinny128Key_t *ks, const void *key) {
    Skinny128Cells_t tk;
    unsigned index;

    tk.row[0] = READ_WORD32(key, 0);
    tk.row[1] = READ_WORD32(key, 4);
    tk.row[2] = READ_WORD32(key, 8);
    tk.row[3] = READ_WORD32(key, 12);

    for (index = 0; index < ks->rounds; ++index) {
#if SKINNY_64BIT
        ks->schedule[index].lrow ^= tk.lrow[0];
#else
        ks->schedule[index].row[0] ^= tk.row[0];
        ks->schedule[index].row[1] ^= tk.row[1];
#endif
        skinny128_permute_tk(&tk);
    }
}

static void skinny128_set_tk2(Skinny128Key_t *ks, const void *key, unsigned key_size) {
    Skinny128Cells_t tk;
    unsigned index;
    uint16_t word;

    if (key_size >= SKINNY128_BLOCK_SIZE) {
        tk.row[0] = READ_WORD32(key, 0);
        tk.row[1] = READ_WORD32(key, 4);
        tk.row[2] = READ_WORD32(key, 8);
        tk.row[3] = READ_WORD32(key, 12);
    } else {
        for (index = 0; index < key_size; index += 4) {
            if ((index + 4) <= key_size) {
                word = READ_WORD32(key, index);
            } else {
                word = READ_BYTE(key, index);
                if ((index + 1) < key_size) word |= (READ_BYTE(key, index + 1) << 8);
                if ((index + 2) < key_size) word |= (READ_BYTE(key, index + 2) << 16);
            }
            tk.row[index / 4] = word;
        }
    }

    for (index = 0; index < ks->rounds; ++index) {
#if SKINNY_64BIT
        ks->schedule[index].lrow ^= tk.lrow[0];
#else
        ks->schedule[index].row[0] ^= tk.row[0];
        ks->schedule[index].row[1] ^= tk.row[1];
#endif
        skinny128_permute_tk(&tk);
#if SKINNY_64BIT
        tk.lrow[0] = skinny128_LFSR2(tk.lrow[0]);
#else
        tk.row[0] = skinny128_LFSR2_32(tk.row[0]);
        tk.row[1] = skinny128_LFSR2_32(tk.row[1]);
#endif
    }
}

static void skinny128_set_tk3(Skinny128Key_t *ks, const void *key, unsigned key_size) {
    Skinny128Cells_t tk;
    unsigned index;
    uint16_t word;

    if (key_size >= SKINNY128_BLOCK_SIZE) {
        tk.row[0] = READ_WORD32(key, 0);
        tk.row[1] = READ_WORD32(key, 4);
        tk.row[2] = READ_WORD32(key, 8);
        tk.row[3] = READ_WORD32(key, 12);
    } else {
        for (index = 0; index < key_size; index += 4) {
            if ((index + 4) <= key_size) {
                word = READ_WORD32(key, index);
            } else {
                word = READ_BYTE(key, index);
                if ((index + 1) < key_size) word |= (READ_BYTE(key, index + 1) << 8);
                if ((index + 2) < key_size) word |= (READ_BYTE(key, index + 2) << 16);
            }
            tk.row[index / 4] = word;
        }
    }

    for (index = 0; index < ks->rounds; ++index) {
#if SKINNY_64BIT
        ks->schedule[index].lrow ^= tk.lrow[0];
#else
        ks->schedule[index].row[0] ^= tk.row[0];
        ks->schedule[index].row[1] ^= tk.row[1];
#endif
        skinny128_permute_tk(&tk);
#if SKINNY_64BIT
        tk.lrow[0] = skinny128_LFSR3(tk.lrow[0]);
#else
        tk.row[0] = skinny128_LFSR3_32(tk.row[0]);
        tk.row[1] = skinny128_LFSR3_32(tk.row[1]);
#endif
    }
}

static void skinny128_set_key_inner(Skinny128Key_t *ks, const void *key, unsigned key_size, const void *tweak) {
    if (!tweak) {
        if (key_size == SKINNY128_BLOCK_SIZE) {
            ks->rounds = 40;
            skinny128_set_tk1(ks, key, key_size, 0);
        } else if (key_size <= (2 * SKINNY128_BLOCK_SIZE)) {
            ks->rounds = 48;
            skinny128_set_tk1(ks, key, SKINNY128_BLOCK_SIZE, 0);
            skinny128_set_tk2(ks, (const uint8_t*)key + SKINNY128_BLOCK_SIZE, key_size - SKINNY128_BLOCK_SIZE);
        } else {
            ks->rounds = 56;
            skinny128_set_tk1(ks, key, SKINNY128_BLOCK_SIZE, 0);
            skinny128_set_tk2(ks, (const uint8_t*)key + SKINNY128_BLOCK_SIZE, SKINNY128_BLOCK_SIZE);
            skinny128_set_tk3(ks, (const uint8_t*)key + SKINNY128_BLOCK_SIZE * 2, key_size - SKINNY128_BLOCK_SIZE * 2);
        }
    } else {
        if (key_size == SKINNY128_BLOCK_SIZE) {
            ks->rounds = 48;
            skinny128_set_tk1(ks, tweak, SKINNY128_BLOCK_SIZE, 1);
            skinny128_set_tk2(ks, key, key_size);
        } else {
            ks->rounds = 56;
            skinny128_set_tk1(ks, tweak, SKINNY128_BLOCK_SIZE, 1);
            skinny128_set_tk2(ks, key, SKINNY128_BLOCK_SIZE);
            skinny128_set_tk3(ks, (const uint8_t*)key + SKINNY128_BLOCK_SIZE, key_size - SKINNY128_BLOCK_SIZE);
        }
    }
}

int skinny128_set_key(Skinny128Key_t *ks, const void *key, unsigned size) {
    if (!ks || !key || size < SKINNY128_BLOCK_SIZE || size > (SKINNY128_BLOCK_SIZE * 3)) {
        return 0;
    }
    skinny128_set_key_inner(ks, key, size, 0);
    return 1;
}

/* ----------------------------------------------------------------------------
 * Encryption and Decryption (from rweather)
 * ------------------------------------------------------------------------- */
void skinny128_ecb_encrypt(void *output, const void *input, const Skinny128Key_t *ks) {
    Skinny128Cells_t state;
    const Skinny128HalfCells_t *schedule = ks->schedule;
    unsigned index;
    uint32_t temp;

    state.row[0] = READ_WORD32(input, 0);
    state.row[1] = READ_WORD32(input, 4);
    state.row[2] = READ_WORD32(input, 8);
    state.row[3] = READ_WORD32(input, 12);

    for (index = ks->rounds; index > 0; --index, ++schedule) {
#if SKINNY_64BIT
        state.lrow[0] = skinny128_sbox(state.lrow[0]);
        state.lrow[1] = skinny128_sbox(state.lrow[1]);
        state.lrow[0] ^= schedule->lrow;
        state.lrow[1] ^= 0x02;
#else
        state.row[0] = skinny128_sbox_32(state.row[0]);
        state.row[1] = skinny128_sbox_32(state.row[1]);
        state.row[2] = skinny128_sbox_32(state.row[2]);
        state.row[3] = skinny128_sbox_32(state.row[3]);
        state.row[0] ^= schedule->row[0];
        state.row[1] ^= schedule->row[1];
        state.row[2] ^= 0x02;
#endif
        state.row[1] = skinny128_rotate_right(state.row[1], 8);
        state.row[2] = skinny128_rotate_right(state.row[2], 16);
        state.row[3] = skinny128_rotate_right(state.row[3], 24);
        state.row[1] ^= state.row[2];
        state.row[2] ^= state.row[0];
        temp = state.row[3] ^ state.row[2];
        state.row[3] = state.row[2];
        state.row[2] = state.row[1];
        state.row[1] = state.row[0];
        state.row[0] = temp;
    }

    WRITE_WORD32(output, 0, state.row[0]);
    WRITE_WORD32(output, 4, state.row[1]);
    WRITE_WORD32(output, 8, state.row[2]);
    WRITE_WORD32(output, 12, state.row[3]);
}

void skinny128_ecb_decrypt(void *output, const void *input, const Skinny128Key_t *ks) {
    Skinny128Cells_t state;
    const Skinny128HalfCells_t *schedule = &(ks->schedule[ks->rounds - 1]);
    unsigned index;
    uint32_t temp;

    state.row[0] = READ_WORD32(input, 0);
    state.row[1] = READ_WORD32(input, 4);
    state.row[2] = READ_WORD32(input, 8);
    state.row[3] = READ_WORD32(input, 12);

    for (index = ks->rounds; index > 0; --index, --schedule) {
        temp = state.row[3];
        state.row[3] = state.row[0];
        state.row[0] = state.row[1];
        state.row[1] = state.row[2];
        state.row[3] ^= temp;
        state.row[2] = temp ^ state.row[0];
        state.row[1] ^= state.row[2];
        state.row[1] = skinny128_rotate_right(state.row[1], 24);
        state.row[2] = skinny128_rotate_right(state.row[2], 16);
        state.row[3] = skinny128_rotate_right(state.row[3], 8);
#if SKINNY_64BIT
        state.lrow[0] ^= schedule->lrow;
        state.lrow[0] = skinny128_inv_sbox(state.lrow[0]);
        state.lrow[1] = skinny128_inv_sbox(state.lrow[1]);
#else
        state.row[0] ^= schedule->row[0];
        state.row[1] ^= schedule->row[1];
        state.row[0] = skinny128_inv_sbox_32(state.row[0]);
        state.row[1] = skinny128_inv_sbox_32(state.row[1]);
        state.row[2] = skinny128_inv_sbox_32(state.row[2]);
        state.row[3] = skinny128_inv_sbox_32(state.row[3]);
#endif
        state.row[2] ^= 0x02;
    }

    WRITE_WORD32(output, 0, state.row[0]);
    WRITE_WORD32(output, 4, state.row[1]);
    WRITE_WORD32(output, 8, state.row[2]);
    WRITE_WORD32(output, 12, state.row[3]);
}

/* ============================================================================
 * Tests (Avalanche, Key Avalanche, Benchmark, Decryption)
 * ============================================================================
 */

/* Helper: count bits set in a byte array */
int count_bits_diff(const uint8_t *a, const uint8_t *b, int len) {
    int count = 0;
    for (int i = 0; i < len; i++) {
        uint8_t x = a[i] ^ b[i];
        while (x) {
            count += (x & 1);
            x >>= 1;
        }
    }
    return count;
}

/* Avalanche test (plaintext bit flipping) */
void test_avalanche(Skinny128Key_t *ks, int num_tests) {
    printf("\n=== Avalanche Test (Plaintext) ===\n");
    srand((unsigned int)time(NULL));
    long long total_bits = 0;
    uint8_t pt1[16], pt2[16], ct1[16], ct2[16];

    for (int i = 0; i < num_tests; i++) {
        for (int j = 0; j < 16; j++) pt1[j] = rand() & 0xFF;
        memcpy(pt2, pt1, 16);
        int byte_pos = rand() % 16;
        int bit_pos = rand() % 8;
        pt2[byte_pos] ^= (1 << bit_pos);

        skinny128_ecb_encrypt(ct1, pt1, ks);
        skinny128_ecb_encrypt(ct2, pt2, ks);
        total_bits += count_bits_diff(ct1, ct2, 16);
    }

    double avg = (double)total_bits / num_tests;
    printf("Tests: %d\n", num_tests);
    printf("Average bits changed: %.4f / 128\n", avg);
    printf("Avalanche percentage: %.2f%%\n", (avg / 128.0) * 100.0);
}

/* Key avalanche test (key bit flipping) */
void test_key_avalanche(Skinny128Key_t *ks, const uint8_t *key, int num_tests) {
    printf("\n=== Key Avalanche Test ===\n");
    srand((unsigned int)time(NULL));
    long long total_bits = 0;
    uint8_t pt[16], ct1[16], ct2[16];
    for (int i = 0; i < 16; i++) pt[i] = rand() & 0xFF;
    skinny128_ecb_encrypt(ct1, pt, ks);

    for (int i = 0; i < num_tests; i++) {
        uint8_t key2[16];
        memcpy(key2, key, 16);
        int byte_pos = rand() % 16;
        int bit_pos = rand() % 8;
        key2[byte_pos] ^= (1 << bit_pos);

        Skinny128Key_t ks2;
        skinny128_set_key(&ks2, key2, 16);
        skinny128_ecb_encrypt(ct2, pt, &ks2);
        total_bits += count_bits_diff(ct1, ct2, 16);
    }

    double avg = (double)total_bits / num_tests;
    printf("Tests: %d\n", num_tests);
    printf("Average bits changed: %.4f / 128\n", avg);
    printf("Key avalanche percentage: %.2f%%\n", (avg / 128.0) * 100.0);
}

/* Performance benchmark */
void benchmark_performance(Skinny128Key_t *ks, int num_blocks) {
    printf("\n=== Performance Benchmark ===\n");
    uint8_t pt[16] = {0}, ct[16];
    clock_t start = clock();
    for (int i = 0; i < num_blocks; i++) {
        skinny128_ecb_encrypt(ct, pt, ks);
    }
    clock_t end = clock();
    double total = (double)(end - start) / CLOCKS_PER_SEC;
    printf("Encrypted %d blocks in %.4f seconds\n", num_blocks, total);
    printf("Average time per block: %.2f microseconds\n", (total / num_blocks) * 1e6);
}

/* Decryption correctness test */
int test_decryption(void) {
    printf("\n=== Decryption Verification ===\n");
    uint8_t key[16] = {0x01,0x23,0x45,0x67,0x89,0xAB,0xCD,0xEF,
                       0xFE,0xDC,0xBA,0x98,0x76,0x54,0x32,0x10};
    Skinny128Key_t ks;
    skinny128_set_key(&ks, key, 16);
    uint8_t pt[16] = "Hello, SKINNY!";
    uint8_t ct[16], dec[16];
    skinny128_ecb_encrypt(ct, pt, &ks);
    skinny128_ecb_decrypt(dec, ct, &ks);
    if (memcmp(pt, dec, 16) == 0) {
        printf("Decryption: PASSED\n");
        return 1;
    } else {
        printf("Decryption: FAILED\n");
        return 0;
    }
}

/* ============================================================================
 * Main: runs all tests
 * ============================================================================
 */
int main() {
    printf("========================================\n");
    printf("SKINNY-128 - Full Test Suite\n");
    printf("========================================\n");

    // Static key (same as Python reference)
    uint8_t key[16] = {
        0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF,
        0xFE, 0xDC, 0xBA, 0x98, 0x76, 0x54, 0x32, 0x10
    };

    Skinny128Key_t ks;
    if (!skinny128_set_key(&ks, key, 16)) {
        printf("ERROR: Failed to set key\n");
        return 1;
    }

    // Example encryption of user input
    char input[256];
    printf("\nEnter plaintext: ");
    fgets(input, sizeof(input), stdin);
    input[strcspn(input, "\n")] = 0;
    uint8_t plaintext[16] = {0};
    int len = strlen(input);
    if (len > 16) len = 16;
    memcpy(plaintext, input, len);
    uint8_t ciphertext[16];
    skinny128_ecb_encrypt(ciphertext, plaintext, &ks);
    printf("Ciphertext (hex): ");
    for (int i = 0; i < 16; i++) printf("%02X", ciphertext[i]);
    printf("\n");

    // 1. Decryption test
    test_decryption();

    // 2. Avalanche test
    test_avalanche(&ks, 10000);

    // 3. Key avalanche test
    test_key_avalanche(&ks, key, 5000);

    // 4. Performance benchmark
    benchmark_performance(&ks, 1000000);

    printf("\n=== All tests completed ===\n");
    return 0;
}