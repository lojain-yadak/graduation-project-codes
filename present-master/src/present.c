/* ============================================================
 * present_unified.c
 * PRESENT-128  |  Block=64bit  |  Key=128bit (static)
 * Output matches Python reference exactly:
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
 * PRESENT S-Box and P-Box
 * ============================================================ */
static const uint8_t Sbox[16] = {
    0xC,0x5,0x6,0xB,0x9,0x0,0xA,0xD,
    0x3,0xE,0xF,0x8,0x4,0x7,0x1,0x2
};

static const uint8_t Sbox_inv[16] = {
    0x5,0xE,0xF,0x8,0xC,0x1,0x2,0xD,
    0xB,0x4,0x6,0x3,0x0,0x7,0x9,0xA
};

/* PBox[i] = destination bit position of source bit i */
static const uint8_t PBox[64] = {
     0,16,32,48, 1,17,33,49, 2,18,34,50, 3,19,35,51,
     4,20,36,52, 5,21,37,53, 6,22,38,54, 7,23,39,55,
     8,24,40,56, 9,25,41,57,10,26,42,58,11,27,43,59,
    12,28,44,60,13,29,45,61,14,30,46,62,15,31,47,63
};

static const uint8_t PBox_inv[64] = {
     0, 4, 8,12,16,20,24,28,32,36,40,44,48,52,56,60,
     1, 5, 9,13,17,21,25,29,33,37,41,45,49,53,57,61,
     2, 6,10,14,18,22,26,30,34,38,42,46,50,54,58,62,
     3, 7,11,15,19,23,27,31,35,39,43,47,51,55,59,63
};

/* ============================================================
 * Key schedule – 128-bit key, 32 rounds
 * Matches Python generateRoundkeys128()
 * ============================================================ */
#define ROUNDS 32

/* We store round keys as uint64_t (top 64 bits of the 128-bit key state) */
static void generate_roundkeys128(const uint8_t key_bytes[16],
                                   uint64_t rk[ROUNDS])
{
    /* Load 128-bit key into two uint64_t (big-endian) */
    __uint128_t key = 0;
    for (int i = 0; i < 16; i++) {
        key = (key << 8) | key_bytes[i];
    }

    for (int i = 1; i <= ROUNDS; i++) {
        /* Extract top 64 bits as round key */
        rk[i-1] = (uint64_t)(key >> 64);

        /* Rotate left 61 */
        key = (key << 61) | (key >> (128 - 61));

        /* Apply S-box to top 8 bits (two nibbles) */
        uint8_t top_byte = (uint8_t)(key >> 120);
        uint8_t s_hi = Sbox[(top_byte >> 4) & 0xF];
        uint8_t s_lo = Sbox[top_byte & 0xF];
        uint8_t new_top = (s_hi << 4) | s_lo;
        key = ((__uint128_t)new_top << 120) | (key & (((__uint128_t)1 << 120) - 1));

        /* XOR round counter into bits 62-66 (key ^= i << 62) */
        key ^= ((__uint128_t)(uint64_t)i << 62);
    }
}

/* ============================================================
 * PRESENT core operations
 * ============================================================ */
static uint64_t add_round_key(uint64_t state, uint64_t rk) {
    return state ^ rk;
}

static uint64_t sbox_layer(uint64_t state) {
    uint64_t out = 0;
    for (int i = 0; i < 16; i++) {
        uint8_t nibble = (state >> (i * 4)) & 0xF;
        out |= (uint64_t)Sbox[nibble] << (i * 4);
    }
    return out;
}

static uint64_t sbox_layer_inv(uint64_t state) {
    uint64_t out = 0;
    for (int i = 0; i < 16; i++) {
        uint8_t nibble = (state >> (i * 4)) & 0xF;
        out |= (uint64_t)Sbox_inv[nibble] << (i * 4);
    }
    return out;
}

static uint64_t p_layer(uint64_t state) {
    uint64_t out = 0;
    for (int i = 0; i < 64; i++) {
        uint64_t bit = (state >> i) & 1ULL;
        out |= bit << PBox[i];
    }
    return out;
}

static uint64_t p_layer_inv(uint64_t state) {
    uint64_t out = 0;
    for (int i = 0; i < 64; i++) {
        uint64_t bit = (state >> i) & 1ULL;
        out |= bit << PBox_inv[i];
    }
    return out;
}

/* ============================================================
 * Encrypt / Decrypt
 * ============================================================ */
static uint64_t present_encrypt(uint64_t state, const uint64_t rk[ROUNDS]) {
    for (int i = 0; i < ROUNDS - 1; i++) {
        state = add_round_key(state, rk[i]);
        state = sbox_layer(state);
        state = p_layer(state);
    }
    return add_round_key(state, rk[ROUNDS - 1]);
}

static uint64_t present_decrypt(uint64_t state, const uint64_t rk[ROUNDS]) {
    for (int i = ROUNDS - 1; i >= 1; i--) {
        state = add_round_key(state, rk[i]);
        state = p_layer_inv(state);
        state = sbox_layer_inv(state);
    }
    return add_round_key(state, rk[0]);
}

/* ============================================================
 * Helpers
 * ============================================================ */
static int hamming_distance(uint64_t a, uint64_t b) {
    uint64_t x = a ^ b;
    int c = 0;
    while (x) { c += x & 1; x >>= 1; }
    return c;
}

static uint64_t bytes_to_u64(const uint8_t b[8]) {
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) v = (v << 8) | b[i];
    return v;
}

static void u64_to_bytes(uint64_t v, uint8_t b[8]) {
    for (int i = 7; i >= 0; i--) { b[i] = v & 0xFF; v >>= 8; }
}

/* ============================================================
 * Static 128-bit key (same as Python reference)
 * ============================================================ */
static const uint8_t STATIC_KEY[16] = {
    0x01,0x23,0x45,0x67,0x89,0xAB,0xCD,0xEF,
    0xFE,0xDC,0xBA,0x98,0x76,0x54,0x32,0x10
};

/* ============================================================
 * Avalanche & Runtime (matching Python output format)
 * ============================================================ */
#define TESTS 1000
#define BLOCK_BITS 64

static void plaintext_avalanche(const uint64_t rk[ROUNDS],
                                 uint8_t blocks[][8], int num_blocks)
{
    long long total_changed = 0;
    long long total_trials  = (long long)TESTS * num_blocks;

    for (int b = 0; b < num_blocks; b++) {
        uint64_t pt = bytes_to_u64(blocks[b]);
        uint64_t ct_orig = present_encrypt(pt, rk);

        for (int t = 0; t < TESTS; t++) {
            int bit_pos = rand() % BLOCK_BITS;
            uint64_t flipped = pt ^ (1ULL << bit_pos);
            uint64_t ct_flip = present_encrypt(flipped, rk);
            total_changed += hamming_distance(ct_orig, ct_flip);
        }
    }

    double avg_bits  = (double)total_changed / total_trials;
    double avalanche = (avg_bits / BLOCK_BITS) * 100.0;

    printf("\nPlaintext Avalanche Effect (Diffusion):\n");
    printf("  Average Changed Bits : %.4f / %d\n", avg_bits, BLOCK_BITS);
    printf("  Avalanche Percentage : %.2f%%\n", avalanche);
}

static void key_avalanche(const uint64_t rk[ROUNDS],
                           uint8_t blocks[][8], int num_blocks)
{
    long long total_changed = 0;
    long long total_trials  = 0;

    for (int b = 0; b < num_blocks; b++) {
        uint64_t pt      = bytes_to_u64(blocks[b]);
        uint64_t ct_orig = present_encrypt(pt, rk);

        for (int t = 0; t < TESTS; t++) {
            /* Flip a random bit in the 128-bit key */
            uint8_t key2[16];
            memcpy(key2, STATIC_KEY, 16);
            int bit_pos = rand() % 128;
            key2[bit_pos / 8] ^= (1 << (bit_pos % 8));

            uint64_t rk2[ROUNDS];
            generate_roundkeys128(key2, rk2);

            uint64_t ct_flip = present_encrypt(pt, rk2);
            total_changed += hamming_distance(ct_orig, ct_flip);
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

static void measure_runtime(const uint64_t rk[ROUNDS],
                              uint8_t blocks[][8], int num_blocks)
{
    int bench = 100000;
    struct timespec ts, te;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    for (int t = 0; t < bench; t++) {
        for (int b = 0; b < num_blocks; b++) {
            uint64_t pt = bytes_to_u64(blocks[b]);
            present_encrypt(pt, rk);
        }
    }
    clock_gettime(CLOCK_MONOTONIC, &te);
    double elapsed = (te.tv_sec - ts.tv_sec) + (te.tv_nsec - ts.tv_nsec) * 1e-9;
    double avg = elapsed / ((double)bench * num_blocks);
    printf("\nAverage Encryption Time per Block: %.10f seconds\n", avg);
}

/* ============================================================
 * Main
 * ============================================================ */
int main(void)
{
    srand((unsigned int)time(NULL));

    /* Read plaintext */
    char input[1024];
    printf("Enter any plaintext: ");
    if (!fgets(input, sizeof(input), stdin)) return 1;
    int len = (int)strlen(input);
    if (len > 0 && input[len-1] == '\n') { input[--len] = '\0'; }

    /* Split into 8-byte blocks (64-bit), pad last block with zeros */
    int num_blocks = (len + 7) / 8;
    if (num_blocks == 0) num_blocks = 1;

    uint8_t (*blocks)[8] = calloc(num_blocks, 8);
    if (!blocks) return 1;

    for (int b = 0; b < num_blocks; b++) {
        for (int j = 0; j < 8; j++) {
            int idx = b * 8 + j;
            blocks[b][j] = (idx < len) ? (uint8_t)input[idx] : 0x00;
        }
    }

    /* Generate round keys */
    uint64_t rk[ROUNDS];
    generate_roundkeys128(STATIC_KEY, rk);

    /* Encrypt all blocks */
    printf("\nCiphertext Blocks:\n");
    for (int b = 0; b < num_blocks; b++) {
        uint64_t pt = bytes_to_u64(blocks[b]);
        uint64_t ct = present_encrypt(pt, rk);
        uint8_t ct_bytes[8];
        u64_to_bytes(ct, ct_bytes);
        for (int i = 0; i < 8; i++) printf("%02x", ct_bytes[i]);
        printf("\n");
    }

    /* Decrypt to verify */
    printf("\nDecrypted: ");
    for (int b = 0; b < num_blocks; b++) {
        uint64_t pt = bytes_to_u64(blocks[b]);
        uint64_t ct = present_encrypt(pt, rk);
        uint64_t dec = present_decrypt(ct, rk);
        uint8_t dec_bytes[8];
        u64_to_bytes(dec, dec_bytes);
        for (int i = 0; i < 8; i++) {
            if (dec_bytes[i] != 0x00) printf("%c", dec_bytes[i]);
        }
    }
    printf("\n");

    /* Avalanche & Runtime */
    plaintext_avalanche(rk, blocks, num_blocks);
    key_avalanche(rk, blocks, num_blocks);
    measure_runtime(rk, blocks, num_blocks);

    free(blocks);
    return 0;
}