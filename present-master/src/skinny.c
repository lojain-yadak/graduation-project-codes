/* ============================================================
 * skinny_unified.c
 * SKINNY-128-128  |  Block=128bit  |  Key=128bit (static)
 * Output format matches PRESENT Python reference:
 *   - Ciphertext blocks (hex)
 *   - Plaintext Avalanche Effect (Diffusion)
 *   - Key Avalanche Effect (Confusion)
 *   - Average Encryption Time per Block
 * ============================================================ */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <time.h>

/* ============================================================
 * Platform detection
 * ============================================================ */
#if defined(__x86_64__) || defined(__x86_64) || defined(__i386__) || defined(__arm__)
#define SKINNY_LITTLE_ENDIAN 1
#else
#define SKINNY_LITTLE_ENDIAN 0
#endif

#if defined(__WORDSIZE) && __WORDSIZE == 64
#define SKINNY_64BIT 1
#else
#define SKINNY_64BIT 0
#endif

#define STATIC_INLINE static inline

/* ============================================================
 * I/O macros
 * ============================================================ */
#define READ_WORD32(ptr, offset) \
    (((uint32_t)(((const uint8_t*)(ptr))[(offset)])) | \
     (((uint32_t)(((const uint8_t*)(ptr))[(offset)+1])) << 8) | \
     (((uint32_t)(((const uint8_t*)(ptr))[(offset)+2])) << 16) | \
     (((uint32_t)(((const uint8_t*)(ptr))[(offset)+3])) << 24))

#define WRITE_WORD32(ptr, offset, value) \
    (((uint8_t*)(ptr))[(offset)]   = (uint8_t)(value), \
     ((uint8_t*)(ptr))[(offset)+1] = (uint8_t)((value) >> 8), \
     ((uint8_t*)(ptr))[(offset)+2] = (uint8_t)((value) >> 16), \
     ((uint8_t*)(ptr))[(offset)+3] = (uint8_t)((value) >> 24))

/* ============================================================
 * SKINNY types
 * ============================================================ */
#define SKINNY128_BLOCK_SIZE 16
#define SKINNY128_MAX_ROUNDS 56

typedef union { uint32_t row[4]; uint64_t lrow[2]; } Skinny128Cells_t;
typedef union { uint32_t row[2]; uint64_t lrow;    } Skinny128HalfCells_t;

typedef struct {
    unsigned rounds;
    Skinny128HalfCells_t schedule[SKINNY128_MAX_ROUNDS];
} Skinny128Key_t;

/* ============================================================
 * LFSR helpers
 * ============================================================ */
STATIC_INLINE uint64_t skinny128_LFSR2(uint64_t x) {
    return ((x << 1) & 0xFEFEFEFEFEFEFEFEULL) ^
           (((x >> 7) ^ (x >> 5)) & 0x0101010101010101ULL);
}
STATIC_INLINE uint32_t skinny128_LFSR2_32(uint32_t x) {
    return ((x << 1) & 0xFEFEFEFEU) ^ (((x >> 7) ^ (x >> 5)) & 0x01010101U);
}

/* ============================================================
 * TweaKey permutation
 * ============================================================ */
STATIC_INLINE void skinny128_permute_tk(Skinny128Cells_t *tk) {
    uint32_t row2 = tk->row[2], row3 = tk->row[3];
    tk->row[2] = tk->row[0];
    tk->row[3] = tk->row[1];
    row3 = (row3 << 16) | (row3 >> 16);
    tk->row[0] = ((row2 >> 8) & 0x000000FFU) |
                 ((row2 << 16) & 0x00FF0000U) |
                 ( row3        & 0xFF00FF00U);
    tk->row[1] = ((row2 >> 16) & 0x000000FFU) |
                 ( row2        & 0xFF000000U)  |
                 ((row3 << 8)  & 0x0000FF00U)  |
                 ( row3        & 0x00FF0000U);
}

STATIC_INLINE uint32_t skinny128_rotate_right(uint32_t x, unsigned n) {
    return (x << n) | (x >> (32 - n));
}

/* ============================================================
 * S-box (forward & inverse) – 32-bit version
 * ============================================================ */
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
    return ((x & 0x08080808U) << 1) | ((x & 0x32323232U) << 2) |
           ((x & 0x01010101U) << 5) | ((x & 0x80808080U) >> 6) |
           ((x & 0x40404040U) >> 4) | ((x & 0x04040404U) >> 2);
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
    return ((x & 0x01010101U) << 2) | ((x & 0x04040404U) << 4) |
           ((x & 0x02020202U) << 6) | ((x & 0x20202020U) >> 5) |
           ((x & 0xC8C8C8C8U) >> 2) | ((x & 0x10101010U) >> 1);
}

/* ============================================================
 * Key schedule – TK1 only (128-bit key → 40 rounds)
 * ============================================================ */
static void skinny128_set_tk1(Skinny128Key_t *ks,
                               const void *key, unsigned key_size)
{
    Skinny128Cells_t tk;
    uint8_t rc = 0;

    tk.row[0] = READ_WORD32(key, 0);
    tk.row[1] = READ_WORD32(key, 4);
    tk.row[2] = READ_WORD32(key, 8);
    tk.row[3] = READ_WORD32(key, 12);
    (void)key_size;

    for (unsigned i = 0; i < ks->rounds; i++) {
        ks->schedule[i].row[0] = tk.row[0];
        ks->schedule[i].row[1] = tk.row[1];

        rc = (rc << 1) ^ ((rc >> 5) & 1) ^ ((rc >> 4) & 1) ^ 0x01;
        rc &= 0x3F;
        ks->schedule[i].row[0] ^= (rc & 0x0F);
        ks->schedule[i].row[1] ^= (rc >> 4);

        skinny128_permute_tk(&tk);
    }
}

int skinny128_set_key(Skinny128Key_t *ks, const void *key, unsigned size) {
    if (!ks || !key || size != SKINNY128_BLOCK_SIZE) return 0;
    ks->rounds = 40;
    skinny128_set_tk1(ks, key, size);
    return 1;
}

/* ============================================================
 * Encrypt / Decrypt
 * ============================================================ */
void skinny128_ecb_encrypt(void *output, const void *input,
                            const Skinny128Key_t *ks)
{
    Skinny128Cells_t state;
    const Skinny128HalfCells_t *sched = ks->schedule;
    uint32_t temp;

    state.row[0] = READ_WORD32(input, 0);
    state.row[1] = READ_WORD32(input, 4);
    state.row[2] = READ_WORD32(input, 8);
    state.row[3] = READ_WORD32(input, 12);

    for (unsigned i = ks->rounds; i > 0; i--, sched++) {
        state.row[0] = skinny128_sbox_32(state.row[0]);
        state.row[1] = skinny128_sbox_32(state.row[1]);
        state.row[2] = skinny128_sbox_32(state.row[2]);
        state.row[3] = skinny128_sbox_32(state.row[3]);

        state.row[0] ^= sched->row[0];
        state.row[1] ^= sched->row[1];
        state.row[2] ^= 0x02;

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

    WRITE_WORD32(output,  0, state.row[0]);
    WRITE_WORD32(output,  4, state.row[1]);
    WRITE_WORD32(output,  8, state.row[2]);
    WRITE_WORD32(output, 12, state.row[3]);
}

void skinny128_ecb_decrypt(void *output, const void *input,
                            const Skinny128Key_t *ks)
{
    Skinny128Cells_t state;
    const Skinny128HalfCells_t *sched = &ks->schedule[ks->rounds - 1];
    uint32_t temp;

    state.row[0] = READ_WORD32(input, 0);
    state.row[1] = READ_WORD32(input, 4);
    state.row[2] = READ_WORD32(input, 8);
    state.row[3] = READ_WORD32(input, 12);

    for (unsigned i = ks->rounds; i > 0; i--, sched--) {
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

        state.row[2] ^= 0x02;

        state.row[0] ^= sched->row[0];
        state.row[1] ^= sched->row[1];

        state.row[0] = skinny128_inv_sbox_32(state.row[0]);
        state.row[1] = skinny128_inv_sbox_32(state.row[1]);
        state.row[2] = skinny128_inv_sbox_32(state.row[2]);
        state.row[3] = skinny128_inv_sbox_32(state.row[3]);
    }

    WRITE_WORD32(output,  0, state.row[0]);
    WRITE_WORD32(output,  4, state.row[1]);
    WRITE_WORD32(output,  8, state.row[2]);
    WRITE_WORD32(output, 12, state.row[3]);
}

/* ============================================================
 * Static key
 * ============================================================ */
static const uint8_t STATIC_KEY[16] = {
    0x01,0x23,0x45,0x67,0x89,0xAB,0xCD,0xEF,
    0xFE,0xDC,0xBA,0x98,0x76,0x54,0x32,0x10
};

/* ============================================================
 * Helpers
 * ============================================================ */
#define BLOCK_BITS 128
#define TESTS      1000

static int hamming_distance(const uint8_t *a, const uint8_t *b, int len) {
    int count = 0;
    for (int i = 0; i < len; i++) {
        uint8_t x = a[i] ^ b[i];
        while (x) { count += x & 1; x >>= 1; }
    }
    return count;
}

/* ============================================================
 * Plaintext Avalanche (Diffusion)
 * ============================================================ */
static void plaintext_avalanche(const Skinny128Key_t *ks,
                                  uint8_t blocks[][16], int num_blocks)
{
    long long total_changed = 0;
    long long total_trials  = (long long)TESTS * num_blocks;

    for (int b = 0; b < num_blocks; b++) {
        uint8_t ct_orig[16], ct_flip[16], pt2[16];
        skinny128_ecb_encrypt(ct_orig, blocks[b], ks);

        for (int t = 0; t < TESTS; t++) {
            memcpy(pt2, blocks[b], 16);
            int bit_pos = rand() % BLOCK_BITS;
            pt2[bit_pos / 8] ^= (1 << (bit_pos % 8));
            skinny128_ecb_encrypt(ct_flip, pt2, ks);
            total_changed += hamming_distance(ct_orig, ct_flip, 16);
        }
    }

    double avg_bits  = (double)total_changed / total_trials;
    double avalanche = (avg_bits / BLOCK_BITS) * 100.0;

    printf("\nPlaintext Avalanche Effect (Diffusion):\n");
    printf("  Average Changed Bits : %.4f / %d\n", avg_bits, BLOCK_BITS);
    printf("  Avalanche Percentage : %.2f%%\n", avalanche);
}

/* ============================================================
 * Key Avalanche (Confusion)
 * ============================================================ */
static void key_avalanche(const Skinny128Key_t *ks,
                           uint8_t blocks[][16], int num_blocks)
{
    long long total_changed = 0;
    long long total_trials  = 0;

    for (int b = 0; b < num_blocks; b++) {
        uint8_t ct_orig[16];
        skinny128_ecb_encrypt(ct_orig, blocks[b], ks);

        for (int t = 0; t < TESTS; t++) {
            uint8_t key2[16];
            memcpy(key2, STATIC_KEY, 16);
            int bit_pos = rand() % 128;
            key2[bit_pos / 8] ^= (1 << (bit_pos % 8));

            Skinny128Key_t ks2;
            skinny128_set_key(&ks2, key2, 16);

            uint8_t ct_flip[16];
            skinny128_ecb_encrypt(ct_flip, blocks[b], &ks2);
            total_changed += hamming_distance(ct_orig, ct_flip, 16);
            total_trials++;
        }
    }

    double avg_bits  = (double)total_changed / total_trials;
    double avalanche = (avg_bits / BLOCK_BITS) * 100.0;

    printf("\nKey Avalanche Effect (Confusion):\n");
    printf("  Total Trials         : %lld\n", total_trials);
    printf("  Average Changed Bits : %.4f / %d\n", avg_bits, BLOCK_BITS);
    printf("  Avalanche Percentage : %.2f%%\n", avalanche);
}

/* ============================================================
 * Runtime measurement
 * ============================================================ */
static void measure_runtime(const Skinny128Key_t *ks,
                              uint8_t blocks[][16], int num_blocks)
{
    uint8_t ct[16];
    int bench = 100000;
    struct timespec ts, te;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    for (int t = 0; t < bench; t++)
        for (int b = 0; b < num_blocks; b++)
            skinny128_ecb_encrypt(ct, blocks[b], ks);
    clock_gettime(CLOCK_MONOTONIC, &te);
    double elapsed = (te.tv_sec - ts.tv_sec) + (te.tv_nsec - ts.tv_nsec) * 1e-9;
    double avg = elapsed / ((double)bench * num_blocks);
    printf("\nAverage Encryption Time per Block: %.8f seconds\n", avg);
}

/* ============================================================
 * Main
 * ============================================================ */
int main(void)
{
    srand((unsigned int)time(NULL));

    char input[1024];
    printf("Enter any plaintext: ");
    if (!fgets(input, sizeof(input), stdin)) return 1;
    int len = (int)strlen(input);
    if (len > 0 && input[len-1] == '\n') { input[--len] = '\0'; }

    /* Split into 16-byte blocks (128-bit), pad last with zeros */
    int num_blocks = (len + 15) / 16;
    if (num_blocks == 0) num_blocks = 1;

    uint8_t (*blocks)[16] = calloc(num_blocks, 16);
    if (!blocks) return 1;

    for (int b = 0; b < num_blocks; b++) {
        for (int j = 0; j < 16; j++) {
            int idx = b * 16 + j;
            blocks[b][j] = (idx < len) ? (uint8_t)input[idx] : 0x00;
        }
    }

    /* Key setup */
    Skinny128Key_t ks;
    skinny128_set_key(&ks, STATIC_KEY, 16);

    /* Encrypt all blocks */
    printf("\nCiphertext Blocks:\n");
    for (int b = 0; b < num_blocks; b++) {
        uint8_t ct[16];
        skinny128_ecb_encrypt(ct, blocks[b], &ks);
        for (int i = 0; i < 16; i++) printf("%02x", ct[i]);
        printf("\n");
    }

    /* Decrypt to verify */
    printf("\nDecrypted: ");
    for (int b = 0; b < num_blocks; b++) {
        uint8_t ct[16], dec[16];
        skinny128_ecb_encrypt(ct, blocks[b], &ks);
        skinny128_ecb_decrypt(dec, ct, &ks);
        for (int i = 0; i < 16; i++)
            if (dec[i] != 0x00) printf("%c", dec[i]);
    }
    printf("\n");

    /* Avalanche & Runtime */
    plaintext_avalanche(&ks, blocks, num_blocks);
    key_avalanche(&ks, blocks, num_blocks);
    measure_runtime(&ks, blocks, num_blocks);

    free(blocks);
    return 0;
}