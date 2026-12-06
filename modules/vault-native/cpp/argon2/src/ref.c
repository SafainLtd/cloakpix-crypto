/*
 * Argon2 reference source code package - reference C implementations
 *
 * Copyright 2015
 * Daniel Dinu, Dmitry Khovratovich, Jean-Philippe Aumasson, and Samuel Neves
 *
 * You may use this work under the terms of a Creative Commons CC0 1.0
 * License/Waiver or the Apache Public License 2.0, at your option. The terms of
 * these licenses can be found at:
 *
 * - CC0 1.0 Universal : https://creativecommons.org/publicdomain/zero/1.0
 * - Apache 2.0        : https://www.apache.org/licenses/LICENSE-2.0
 *
 * You should have received a copy of both of these licenses along with this
 * software. If not, they may be obtained at the above URLs.
 */

#include <stdint.h>
#include <string.h>
#include <stdlib.h>

#include "argon2.h"
#include "core.h"

#include "blake2/blamka-round-ref.h"
#include "blake2/blake2-impl.h"
#include "blake2/blake2.h"

#if defined(__aarch64__) && !defined(ARGON2_FORCE_REF)
#include <arm_neon.h>

static BLAKE2_INLINE uint64x2_t fBlaMka_neon(uint64x2_t x, uint64x2_t y) {
    uint32x2_t xl = vmovn_u64(x);
    uint32x2_t yl = vmovn_u64(y);
    uint64x2_t xy = vmull_u32(xl, yl);
    return vaddq_u64(vaddq_u64(x, y), vshlq_n_u64(xy, 1));
}

static BLAKE2_INLINE uint64x2_t rotr64_32_neon(uint64x2_t x) {
    return vreinterpretq_u64_u32(vrev64q_u32(vreinterpretq_u32_u64(x)));
}

static BLAKE2_INLINE uint64x2_t rotr64_24_neon(uint64x2_t x, uint8x16_t tbl) {
    return vreinterpretq_u64_u8(vqtbl1q_u8(vreinterpretq_u8_u64(x), tbl));
}

static BLAKE2_INLINE uint64x2_t rotr64_16_neon(uint64x2_t x, uint8x16_t tbl) {
    return vreinterpretq_u64_u8(vqtbl1q_u8(vreinterpretq_u8_u64(x), tbl));
}

static BLAKE2_INLINE uint64x2_t rotr64_63_neon(uint64x2_t x) {
    return vsriq_n_u64(vshlq_n_u64(x, 1), x, 63);
}

#define G_NEON(a, b, c, d, tbl24, tbl16)                                       \
    do {                                                                       \
        a = fBlaMka_neon(a, b);                                                \
        d = rotr64_32_neon(veorq_u64(d, a));                                   \
        c = fBlaMka_neon(c, d);                                                \
        b = rotr64_24_neon(veorq_u64(b, c), tbl24);                            \
        a = fBlaMka_neon(a, b);                                                \
        d = rotr64_16_neon(veorq_u64(d, a), tbl16);                            \
        c = fBlaMka_neon(c, d);                                                \
        b = rotr64_63_neon(veorq_u64(b, c));                                   \
    } while ((void)0, 0)

#define BLAKE2_ROUND_NEON(t0, t1, t2, t3, t4, t5, t6, t7, tbl24, tbl16)        \
    do {                                                                       \
        uint64x2_t tmp;                                                        \
        G_NEON(t0, t2, t4, t6, tbl24, tbl16);                                  \
        G_NEON(t1, t3, t5, t7, tbl24, tbl16);                                  \
        tmp = vextq_u64(t2, t3, 1);                                            \
        t3 = vextq_u64(t3, t2, 1);                                             \
        t2 = tmp;                                                              \
        tmp = t4;                                                              \
        t4 = t5;                                                               \
        t5 = tmp;                                                              \
        tmp = vextq_u64(t7, t6, 1);                                            \
        t7 = vextq_u64(t6, t7, 1);                                             \
        t6 = tmp;                                                              \
        G_NEON(t0, t2, t4, t6, tbl24, tbl16);                                  \
        G_NEON(t1, t3, t5, t7, tbl24, tbl16);                                  \
        tmp = vextq_u64(t3, t2, 1);                                            \
        t3 = vextq_u64(t2, t3, 1);                                             \
        t2 = tmp;                                                              \
        tmp = t4;                                                              \
        t4 = t5;                                                               \
        t5 = tmp;                                                              \
        tmp = vextq_u64(t6, t7, 1);                                            \
        t7 = vextq_u64(t7, t6, 1);                                             \
        t6 = tmp;                                                              \
    } while ((void)0, 0)

static void fill_block(const block *prev_block, const block *ref_block,
                       block *next_block, int with_xor) {
    static const uint8_t tbl24_bytes[16] = {
        3, 4, 5, 6, 7, 0, 1, 2, 11, 12, 13, 14, 15, 8, 9, 10
    };
    static const uint8_t tbl16_bytes[16] = {
        2, 3, 4, 5, 6, 7, 0, 1, 10, 11, 12, 13, 14, 15, 8, 9
    };
    const uint8x16_t tbl24 = vld1q_u8(tbl24_bytes);
    const uint8x16_t tbl16 = vld1q_u8(tbl16_bytes);

    uint64x2_t block_XY[ARGON2_OWORDS_IN_BLOCK];
    uint64x2_t state[ARGON2_OWORDS_IN_BLOCK];
    unsigned i;

    for (i = 0; i < ARGON2_OWORDS_IN_BLOCK; ++i) {
        uint64x2_t r = veorq_u64(vld1q_u64(ref_block->v + 2 * i),
                                 vld1q_u64(prev_block->v + 2 * i));
        state[i] = r;
        block_XY[i] = with_xor ? veorq_u64(r, vld1q_u64(next_block->v + 2 * i)) : r;
    }

    for (i = 0; i < 8; ++i) {
        unsigned base = 8 * i;
        BLAKE2_ROUND_NEON(state[base + 0], state[base + 1], state[base + 2],
                          state[base + 3], state[base + 4], state[base + 5],
                          state[base + 6], state[base + 7], tbl24, tbl16);
    }

    for (i = 0; i < 8; ++i) {
        BLAKE2_ROUND_NEON(state[i + 0], state[i + 8], state[i + 16],
                          state[i + 24], state[i + 32], state[i + 40],
                          state[i + 48], state[i + 56], tbl24, tbl16);
    }

    for (i = 0; i < ARGON2_OWORDS_IN_BLOCK; ++i) {
        vst1q_u64(next_block->v + 2 * i, veorq_u64(block_XY[i], state[i]));
    }
}
#else
/*
 * Function fills a new memory block and optionally XORs the old block over the new one.
 * @next_block must be initialized.
 * @param prev_block Pointer to the previous block
 * @param ref_block Pointer to the reference block
 * @param next_block Pointer to the block to be constructed
 * @param with_xor Whether to XOR into the new block (1) or just overwrite (0)
 * @pre all block pointers must be valid
 */
static void fill_block(const block *prev_block, const block *ref_block,
                       block *next_block, int with_xor) {
    block blockR, block_tmp;
    unsigned i;

    copy_block(&blockR, ref_block);
    xor_block(&blockR, prev_block);
    copy_block(&block_tmp, &blockR);
    /* Now blockR = ref_block + prev_block and block_tmp = ref_block + prev_block */
    if (with_xor) {
        /* Saving the next block contents for XOR over: */
        xor_block(&block_tmp, next_block);
        /* Now blockR = ref_block + prev_block and
           block_tmp = ref_block + prev_block + next_block */
    }

    /* Apply Blake2 on columns of 64-bit words: (0,1,...,15) , then
       (16,17,..31)... finally (112,113,...127) */
    for (i = 0; i < 8; ++i) {
        BLAKE2_ROUND_NOMSG(
            blockR.v[16 * i], blockR.v[16 * i + 1], blockR.v[16 * i + 2],
            blockR.v[16 * i + 3], blockR.v[16 * i + 4], blockR.v[16 * i + 5],
            blockR.v[16 * i + 6], blockR.v[16 * i + 7], blockR.v[16 * i + 8],
            blockR.v[16 * i + 9], blockR.v[16 * i + 10], blockR.v[16 * i + 11],
            blockR.v[16 * i + 12], blockR.v[16 * i + 13], blockR.v[16 * i + 14],
            blockR.v[16 * i + 15]);
    }

    /* Apply Blake2 on rows of 64-bit words: (0,1,16,17,...112,113), then
       (2,3,18,19,...,114,115).. finally (14,15,30,31,...,126,127) */
    for (i = 0; i < 8; i++) {
        BLAKE2_ROUND_NOMSG(
            blockR.v[2 * i], blockR.v[2 * i + 1], blockR.v[2 * i + 16],
            blockR.v[2 * i + 17], blockR.v[2 * i + 32], blockR.v[2 * i + 33],
            blockR.v[2 * i + 48], blockR.v[2 * i + 49], blockR.v[2 * i + 64],
            blockR.v[2 * i + 65], blockR.v[2 * i + 80], blockR.v[2 * i + 81],
            blockR.v[2 * i + 96], blockR.v[2 * i + 97], blockR.v[2 * i + 112],
            blockR.v[2 * i + 113]);
    }

    copy_block(next_block, &block_tmp);
    xor_block(next_block, &blockR);
}
#endif

static void next_addresses(block *address_block, block *input_block,
                           const block *zero_block) {
    input_block->v[6]++;
    fill_block(zero_block, input_block, address_block, 0);
    fill_block(zero_block, address_block, address_block, 0);
}

void fill_segment(const argon2_instance_t *instance,
                  argon2_position_t position) {
    block *ref_block = NULL, *curr_block = NULL;
    block address_block, input_block, zero_block;
    uint64_t pseudo_rand, ref_index, ref_lane;
    uint32_t prev_offset, curr_offset;
    uint32_t starting_index;
    uint32_t i;
    int data_independent_addressing;

    if (instance == NULL) {
        return;
    }

    data_independent_addressing =
        (instance->type == Argon2_i) ||
        (instance->type == Argon2_id && (position.pass == 0) &&
         (position.slice < ARGON2_SYNC_POINTS / 2));

    if (data_independent_addressing) {
        init_block_value(&zero_block, 0);
        init_block_value(&input_block, 0);

        input_block.v[0] = position.pass;
        input_block.v[1] = position.lane;
        input_block.v[2] = position.slice;
        input_block.v[3] = instance->memory_blocks;
        input_block.v[4] = instance->passes;
        input_block.v[5] = instance->type;
    }

    starting_index = 0;

    if ((0 == position.pass) && (0 == position.slice)) {
        starting_index = 2; /* we have already generated the first two blocks */

        /* Don't forget to generate the first block of addresses: */
        if (data_independent_addressing) {
            next_addresses(&address_block, &input_block, &zero_block);
        }
    }

    /* Offset of the current block */
    curr_offset = position.lane * instance->lane_length +
                  position.slice * instance->segment_length + starting_index;

    if (0 == curr_offset % instance->lane_length) {
        /* Last block in this lane */
        prev_offset = curr_offset + instance->lane_length - 1;
    } else {
        /* Previous block */
        prev_offset = curr_offset - 1;
    }

    for (i = starting_index; i < instance->segment_length;
         ++i, ++curr_offset, ++prev_offset) {
        /*1.1 Rotating prev_offset if needed */
        if (curr_offset % instance->lane_length == 1) {
            prev_offset = curr_offset - 1;
        }

        /* 1.2 Computing the index of the reference block */
        /* 1.2.1 Taking pseudo-random value from the previous block */
        if (data_independent_addressing) {
            if (i % ARGON2_ADDRESSES_IN_BLOCK == 0) {
                next_addresses(&address_block, &input_block, &zero_block);
            }
            pseudo_rand = address_block.v[i % ARGON2_ADDRESSES_IN_BLOCK];
        } else {
            pseudo_rand = instance->memory[prev_offset].v[0];
        }

        /* 1.2.2 Computing the lane of the reference block */
        ref_lane = ((pseudo_rand >> 32)) % instance->lanes;

        if ((position.pass == 0) && (position.slice == 0)) {
            /* Can not reference other lanes yet */
            ref_lane = position.lane;
        }

        /* 1.2.3 Computing the number of possible reference block within the
         * lane.
         */
        position.index = i;
        ref_index = index_alpha(instance, &position, pseudo_rand & 0xFFFFFFFF,
                                ref_lane == position.lane);

        /* 2 Creating a new block */
        ref_block =
            instance->memory + instance->lane_length * ref_lane + ref_index;
        curr_block = instance->memory + curr_offset;
        if (ARGON2_VERSION_10 == instance->version) {
            /* version 1.2.1 and earlier: overwrite, not XOR */
            fill_block(instance->memory + prev_offset, ref_block, curr_block, 0);
        } else {
            if(0 == position.pass) {
                fill_block(instance->memory + prev_offset, ref_block,
                           curr_block, 0);
            } else {
                fill_block(instance->memory + prev_offset, ref_block,
                           curr_block, 1);
            }
        }
    }
}
