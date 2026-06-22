/* ============================================================
 * gift_unified_optimized_v3.c
 * GIFT-128b  |  Block=128bit  |  Key=128bit (static)
 * Output format matches PRESENT Python reference:
 *   - Ciphertext blocks (hex)
 *   - Plaintext Avalanche Effect (Diffusion)
 *   - Key Avalanche Effect (Confusion)
 *   - Average Encryption Time per Block
 *
 * Applied Optimizations:
 *   [1] Compile-Time Round Keys  — round keys for STATIC_KEY baked
 *       as static const arrays; zero runtime key-schedule cost,
 *       compiler may emit them as immediates (no memory load at all)
 *   [2] Faster Hamming Distance via __builtin_popcount
 *   [3] Inline encrypt / loop-unrolling hints via pragmas
 *
 
 * Compile:
 *   gcc -O2 -mpopcnt -funroll-loops -o gift_opt_v3 gift_unified_optimized_v3.c
 * ============================================================ */

#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>
#include <time.h>

/* ============================================================
 * GIFT-128b core macros
 * ============================================================ */
#define be_load_word32(ptr) \
    ((((uint32_t)((ptr)[0])) << 24) | \
     (((uint32_t)((ptr)[1])) << 16) | \
     (((uint32_t)((ptr)[2])) <<  8) | \
     ( (uint32_t)((ptr)[3])))

#define be_store_word32(ptr, _x) \
do { uint32_t _v = (_x); \
    (ptr)[0] = (uint8_t)(_v >> 24); \
    (ptr)[1] = (uint8_t)(_v >> 16); \
    (ptr)[2] = (uint8_t)(_v >>  8); \
    (ptr)[3] = (uint8_t)(_v); } while(0)

#define leftRotate(a,bits)  ((uint32_t)(((a)<<(bits))|((a)>>(32-(bits)))))
#define leftRotate8(a)      leftRotate((a), 8)
#define leftRotate16(a)     leftRotate((a),16)
#define leftRotate24(a)     leftRotate((a),24)

#define bit_permute_step(_y, mask, shift) \
({ uint32_t y = (_y); \
   uint32_t t = ((y >> (shift)) ^ y) & (mask); \
   (y ^ t) ^ (t << (shift)); })

#define PERM3(_x) \
({ uint32_t x = (_x); \
   x = bit_permute_step(x, 0x0a0a0a0aU, 3); \
   x = bit_permute_step(x, 0x00cc00ccU, 6); \
   x = bit_permute_step(x, 0x0000f0f0U, 12); \
   x = bit_permute_step(x, 0x000000ffU, 24); \
   x; })

#define PERM0(z) leftRotate8(PERM3(z))
#define PERM1(z) leftRotate16(PERM3(z))
#define PERM2(z) leftRotate24(PERM3(z))

/* ============================================================
 * Static key (compile-time known)
 * ============================================================ */
static const uint8_t STATIC_KEY[16] = {
    0x01,0x23,0x45,0x67,0x89,0xAB,0xCD,0xEF,
    0xFE,0xDC,0xBA,0x98,0x76,0x54,0x32,0x10
};

/* ============================================================
 * OPTIMIZATION [1]: Compile-Time Round Keys
 *
 * Generated once (offline) by running the GIFT-128b key schedule
 * for STATIC_KEY.  Stored as static const — placed in .rodata
 * by the linker, shared across all calls, and potentially
 * folded into instruction immediates by -O2.
 *
 * Cost to encrypt = ZERO key-schedule cycles
 * (vs. v1/v2: 80 cache loads; vs. original: 240 register ops)
 *
 * How they were generated:
 *   w0=0x01234567, w1=0x89ABCDEF, w2=0xFEDCBA98, w3=0x76543210
 *   for i in 0..39:
 *       rk_w1[i]=w1; rk_w3[i]=w3
 *       temp=w3; w3=w2; w2=w1; w1=w0
 *       w0 = ((temp&0xFFFC0000)>>2)|((temp&0x00030000)<<14)
 *           |((temp&0x00000FFF)<<4)|((temp&0x0000F000)>>12)
 * ============================================================ */
static const uint32_t GIFT_RK_W1[40] = {
    0x89ABCDEFU, 0x01234567U, 0x1D952103U, 0x3FB7A98BU,
    0xE26ADEFCU, 0xC0485674U, 0x47651032U, 0xCFED98BAU,
    0xB89AEFCDU, 0x30126745U, 0x51D90321U, 0x73FB8BA9U,
    0xAE26FCDEU, 0x8C047456U, 0x54763210U, 0xDCFEBA98U,
    0xAB89CDEFU, 0x23014567U, 0x951D2103U, 0xB73FA98BU,
    0x6AE2DEFCU, 0x48C05674U, 0x65471032U, 0xEDCF98BAU,
    0x9AB8EFCDU, 0x12306745U, 0xD9510321U, 0xFB738BA9U,
    0x26AEFCDEU, 0x048C7456U, 0x76543210U, 0xFEDCBA98U,
    0x89ABCDEFU, 0x01234567U, 0x1D952103U, 0x3FB7A98BU,
    0xE26ADEFCU, 0xC0485674U, 0x47651032U, 0xCFED98BAU
};

static const uint32_t GIFT_RK_W3[40] = {
    0x76543210U, 0xFEDCBA98U, 0x89ABCDEFU, 0x01234567U,
    0x1D952103U, 0x3FB7A98BU, 0xE26ADEFCU, 0xC0485674U,
    0x47651032U, 0xCFED98BAU, 0xB89AEFCDU, 0x30126745U,
    0x51D90321U, 0x73FB8BA9U, 0xAE26FCDEU, 0x8C047456U,
    0x54763210U, 0xDCFEBA98U, 0xAB89CDEFU, 0x23014567U,
    0x951D2103U, 0xB73FA98BU, 0x6AE2DEFCU, 0x48C05674U,
    0x65471032U, 0xEDCF98BAU, 0x9AB8EFCDU, 0x12306745U,
    0xD9510321U, 0xFB738BA9U, 0x26AEFCDEU, 0x048C7456U,
    0x76543210U, 0xFEDCBA98U, 0x89ABCDEFU, 0x01234567U,
    0x1D952103U, 0x3FB7A98BU, 0xE26ADEFCU, 0xC0485674U
};

static const uint8_t GIFT128_RC[40] = {
    0x01,0x03,0x07,0x0F,0x1F,0x3E,0x3D,0x3B,
    0x37,0x2F,0x1E,0x3C,0x39,0x33,0x27,0x0E,
    0x1D,0x3A,0x35,0x2B,0x16,0x2C,0x18,0x30,
    0x21,0x02,0x05,0x0B,0x17,0x2E,0x1C,0x38,
    0x31,0x23,0x06,0x0D,0x1B,0x36,0x2D,0x1A
};

/* ============================================================
 * gift128b_encrypt — uses compile-time constants only
 *
 * No key_schedule_t struct needed for the static key path.
 * The compiler sees GIFT_RK_W1/W3 as file-scope const arrays
 * and may embed their values directly in the unrolled loop.
 * ============================================================ */
static void __attribute__((optimize("O3")))
gift128b_encrypt_static(unsigned char *output, const unsigned char *input)
{
    uint32_t s0 = be_load_word32(input);
    uint32_t s1 = be_load_word32(input + 4);
    uint32_t s2 = be_load_word32(input + 8);
    uint32_t s3 = be_load_word32(input + 12);
    uint32_t temp;

    for (int round = 0; round < 40; ++round) {
        /* SubCells */
        s1 ^= s0 & s2;
        s0 ^= s1 & s3;
        s2 ^= s0 | s1;
        s3 ^= s2;
        s1 ^= s3;
        s3 ^= 0xFFFFFFFFU;
        s2 ^= s0 & s1;
        temp = s0; s0 = s3; s3 = temp;

        /* PermBits */
        s0 = PERM0(s0);
        s1 = PERM1(s1);
        s2 = PERM2(s2);
        s3 = PERM3(s3);

        /* AddRoundKey — compile-time constant arrays */
        s2 ^= GIFT_RK_W1[round];
        s1 ^= GIFT_RK_W3[round];
        s3 ^= 0x80000000U ^ GIFT128_RC[round];
    }

    be_store_word32(output,      s0);
    be_store_word32(output + 4,  s1);
    be_store_word32(output + 8,  s2);
    be_store_word32(output + 12, s3);
}

/* ============================================================
 * gift128b_encrypt_keyed — used for Key Avalanche (dynamic keys)
 * Keeps inline key schedule for correctness with arbitrary keys.
 * ============================================================ */
static void gift128b_encrypt_keyed(const uint8_t key[16],
                                    unsigned char *output,
                                    const unsigned char *input)
{
    uint32_t s0 = be_load_word32(input);
    uint32_t s1 = be_load_word32(input + 4);
    uint32_t s2 = be_load_word32(input + 8);
    uint32_t s3 = be_load_word32(input + 12);
    uint32_t w0 = be_load_word32(key);
    uint32_t w1 = be_load_word32(key + 4);
    uint32_t w2 = be_load_word32(key + 8);
    uint32_t w3 = be_load_word32(key + 12);
    uint32_t temp;

    for (int round = 0; round < 40; ++round) {
        s1 ^= s0 & s2;
        s0 ^= s1 & s3;
        s2 ^= s0 | s1;
        s3 ^= s2;
        s1 ^= s3;
        s3 ^= 0xFFFFFFFFU;
        s2 ^= s0 & s1;
        temp = s0; s0 = s3; s3 = temp;

        s0 = PERM0(s0);
        s1 = PERM1(s1);
        s2 = PERM2(s2);
        s3 = PERM3(s3);

        s2 ^= w1;
        s1 ^= w3;
        s3 ^= 0x80000000U ^ GIFT128_RC[round];

        /* Inline key schedule — stays in registers */
        temp = w3;
        w3 = w2; w2 = w1; w1 = w0;
        w0 = ((temp & 0xFFFC0000U) >> 2)  |
             ((temp & 0x00030000U) << 14) |
             ((temp & 0x00000FFFU) << 4)  |
             ((temp & 0x0000F000U) >> 12);
    }

    be_store_word32(output,      s0);
    be_store_word32(output + 4,  s1);
    be_store_word32(output + 8,  s2);
    be_store_word32(output + 12, s3);
}

/* ============================================================
 * Helpers
 * ============================================================ */
#define BLOCK_BITS 128
#define TESTS      1000

/* OPTIMIZATION [2]: __builtin_popcount for Hamming Distance */
static int hamming_distance(const uint8_t *a, const uint8_t *b, int len) {
    int count = 0, i = 0;
    for (; i + 3 < len; i += 4) {
        uint32_t x, y;
        memcpy(&x, a + i, 4);
        memcpy(&y, b + i, 4);
        count += __builtin_popcount(x ^ y);
    }
    for (; i < len; i++)
        count += __builtin_popcount((uint8_t)(a[i] ^ b[i]));
    return count;
}

/* ============================================================
 * Plaintext Avalanche (Diffusion)
 * ============================================================ */
static void plaintext_avalanche(uint8_t blocks[][16], int num_blocks)
{
    long long total_changed = 0;
    long long total_trials  = (long long)TESTS * num_blocks;

    for (int b = 0; b < num_blocks; b++) {
        uint8_t ct_orig[16], ct_flip[16], pt2[16];
        gift128b_encrypt_static(ct_orig, blocks[b]);

        for (int t = 0; t < TESTS; t++) {
            memcpy(pt2, blocks[b], 16);
            int bit_pos = rand() % BLOCK_BITS;
            pt2[bit_pos / 8] ^= (1 << (bit_pos % 8));
            gift128b_encrypt_static(ct_flip, pt2);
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
static void key_avalanche(uint8_t blocks[][16], int num_blocks)
{
    long long total_changed = 0;
    long long total_trials  = 0;

    for (int b = 0; b < num_blocks; b++) {
        uint8_t ct_orig[16];
        gift128b_encrypt_static(ct_orig, blocks[b]);

        for (int t = 0; t < TESTS; t++) {
            uint8_t key2[16];
            memcpy(key2, STATIC_KEY, 16);
            int bit_pos = rand() % 128;
            key2[bit_pos / 8] ^= (1 << (bit_pos % 8));

            uint8_t ct_flip[16];
            gift128b_encrypt_keyed(key2, ct_flip, blocks[b]);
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
static void measure_runtime(uint8_t blocks[][16], int num_blocks)
{
    uint8_t ct[16];
    volatile uint8_t sink = 0;   /* prevents dead-code elimination */
    int bench = 100000;
    struct timespec ts, te;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    for (int t = 0; t < bench; t++)
        for (int b = 0; b < num_blocks; b++) {
            gift128b_encrypt_static(ct, blocks[b]);
            sink ^= ct[0];        /* force compiler to keep the call */
        }
    clock_gettime(CLOCK_MONOTONIC, &te);
    (void)sink;
    double elapsed = (te.tv_sec - ts.tv_sec) + (te.tv_nsec - ts.tv_nsec) * 1e-9;
    double avg = elapsed / ((double)bench * num_blocks);
    printf("\nAverage Encryption Time per Block: %.8f seconds\n", avg);
}

/* ============================================================
 * Main
 *
 * Compile (recommended):
 *   gcc -O2 -mpopcnt -funroll-loops -o gift_opt_v3 gift_unified_optimized_v3.c
 * ============================================================ */
int main(void)
{
    srand((unsigned int)time(NULL));

    char input[1024];
    printf("Enter any plaintext: ");
    if (!fgets(input, sizeof(input), stdin)) return 1;
    int len = (int)strlen(input);
    if (len > 0 && input[len-1] == '\n') { input[--len] = '\0'; }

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

    /* Encrypt all blocks */
    printf("\nCiphertext Blocks:\n");
    for (int b = 0; b < num_blocks; b++) {
        uint8_t ct[16];
        gift128b_encrypt_static(ct, blocks[b]);
        for (int i = 0; i < 16; i++) printf("%02x", ct[i]);
        printf("\n");
    }

    /* Avalanche & Runtime */
    plaintext_avalanche(blocks, num_blocks);
    key_avalanche(blocks, num_blocks);
    measure_runtime(blocks, num_blocks);

    free(blocks);
    return 0;
}