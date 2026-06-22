/* ============================================================
 * gift_unified.c
 * GIFT-128b  |  Block=128bit  |  Key=128bit (static)
 * Output format matches PRESENT Python reference:
 *   - Ciphertext blocks (hex)
 *   - Plaintext Avalanche Effect (Diffusion)
 *   - Key Avalanche Effect (Confusion)
 *   - Average Encryption Time per Block
 * ============================================================ */

#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>
#include <time.h>

/* ============================================================
 * GIFT-128b core (rweather implementation – unchanged logic)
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
#define rightRotate(a,bits) ((uint32_t)(((a)>>(bits))|((a)<<(32-(bits)))))

#define leftRotate8(a)  leftRotate((a), 8)
#define leftRotate16(a) leftRotate((a),16)
#define leftRotate24(a) leftRotate((a),24)
#define rightRotate8(a)  rightRotate((a), 8)
#define rightRotate16(a) rightRotate((a),16)
#define rightRotate24(a) rightRotate((a),24)

typedef struct { uint32_t k[4]; } gift128b_key_schedule_t;

static const uint8_t GIFT128_RC[40] = {
    0x01,0x03,0x07,0x0F,0x1F,0x3E,0x3D,0x3B,
    0x37,0x2F,0x1E,0x3C,0x39,0x33,0x27,0x0E,
    0x1D,0x3A,0x35,0x2B,0x16,0x2C,0x18,0x30,
    0x21,0x02,0x05,0x0B,0x17,0x2E,0x1C,0x38,
    0x31,0x23,0x06,0x0D,0x1B,0x36,0x2D,0x1A
};

#define bit_permute_step(_y, mask, shift) \
({ uint32_t y = (_y); \
   uint32_t t = ((y >> (shift)) ^ y) & (mask); \
   (y ^ t) ^ (t << (shift)); })

#define PERM3(_x) \
({ uint32_t x = (_x); \
   x = bit_permute_step(x, 0x0a0a0a0a, 3); \
   x = bit_permute_step(x, 0x00cc00cc, 6); \
   x = bit_permute_step(x, 0x0000f0f0, 12); \
   x = bit_permute_step(x, 0x000000ff, 24); \
   x; })

#define PERM0(z) leftRotate8(PERM3(z))
#define PERM1(z) leftRotate16(PERM3(z))
#define PERM2(z) leftRotate24(PERM3(z))

static int gift128b_init(gift128b_key_schedule_t *ks,
                          const unsigned char *key, size_t key_len)
{
    if (!ks || !key || key_len != 16) return 0;
    ks->k[0] = be_load_word32(key);
    ks->k[1] = be_load_word32(key + 4);
    ks->k[2] = be_load_word32(key + 8);
    ks->k[3] = be_load_word32(key + 12);
    return 1;
}

static void gift128b_encrypt(const gift128b_key_schedule_t *ks,
                              unsigned char *output,
                              const unsigned char *input)
{
    uint32_t s0, s1, s2, s3;
    uint32_t w0, w1, w2, w3, temp;
    uint8_t round;

    s0 = be_load_word32(input);
    s1 = be_load_word32(input + 4);
    s2 = be_load_word32(input + 8);
    s3 = be_load_word32(input + 12);

    w0 = ks->k[0]; w1 = ks->k[1];
    w2 = ks->k[2]; w3 = ks->k[3];

    for (round = 0; round < 40; ++round) {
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

        /* AddRoundKey */
        s2 ^= w1;
        s1 ^= w3;
        s3 ^= 0x80000000U ^ GIFT128_RC[round];

        /* Key schedule */
        temp = w3;
        w3 = w2; w2 = w1; w1 = w0;
        w0 = ((temp & 0xFFFC0000U) >> 2) |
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
static void plaintext_avalanche(const gift128b_key_schedule_t *ks,
                                  uint8_t blocks[][16], int num_blocks)
{
    long long total_changed = 0;
    long long total_trials  = (long long)TESTS * num_blocks;

    for (int b = 0; b < num_blocks; b++) {
        uint8_t ct_orig[16], ct_flip[16], pt2[16];
        gift128b_encrypt(ks, ct_orig, blocks[b]);

        for (int t = 0; t < TESTS; t++) {
            memcpy(pt2, blocks[b], 16);
            int bit_pos = rand() % BLOCK_BITS;
            pt2[bit_pos / 8] ^= (1 << (bit_pos % 8));
            gift128b_encrypt(ks, ct_flip, pt2);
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
static void key_avalanche(const gift128b_key_schedule_t *ks,
                           uint8_t blocks[][16], int num_blocks)
{
    long long total_changed = 0;
    long long total_trials  = 0;

    for (int b = 0; b < num_blocks; b++) {
        uint8_t ct_orig[16];
        gift128b_encrypt(ks, ct_orig, blocks[b]);

        for (int t = 0; t < TESTS; t++) {
            uint8_t key2[16];
            memcpy(key2, STATIC_KEY, 16);
            int bit_pos = rand() % 128;
            key2[bit_pos / 8] ^= (1 << (bit_pos % 8));

            gift128b_key_schedule_t ks2;
            gift128b_init(&ks2, key2, 16);

            uint8_t ct_flip[16];
            gift128b_encrypt(&ks2, ct_flip, blocks[b]);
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
static void measure_runtime(const gift128b_key_schedule_t *ks,
                              uint8_t blocks[][16], int num_blocks)
{
    uint8_t ct[16];
    int bench = 100000;
    struct timespec ts, te;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    for (int t = 0; t < bench; t++)
        for (int b = 0; b < num_blocks; b++)
            gift128b_encrypt(ks, ct, blocks[b]);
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
    gift128b_key_schedule_t ks;
    gift128b_init(&ks, STATIC_KEY, 16);

    /* Encrypt all blocks */
    printf("\nCiphertext Blocks:\n");
    for (int b = 0; b < num_blocks; b++) {
        uint8_t ct[16];
        gift128b_encrypt(&ks, ct, blocks[b]);
        for (int i = 0; i < 16; i++) printf("%02x", ct[i]);
        printf("\n");
    }

    /* Avalanche & Runtime */
    plaintext_avalanche(&ks, blocks, num_blocks);
    key_avalanche(&ks, blocks, num_blocks);
    measure_runtime(&ks, blocks, num_blocks);

    free(blocks);
    return 0;
}