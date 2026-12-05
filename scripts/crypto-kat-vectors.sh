#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Regenerate diagnostic AES known answers independently with OpenSSL EVP.
# Usage: crypto-kat-vectors.sh scratch-dir compiler [args...]
set -eu
scratch=$(realpath "${1:?scratch directory required}")
shift
: "${1:?C compiler required}"
work=$(mktemp -d "$scratch/crypto-kat.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT HUP INT TERM
cat > "$work/vectors.c" <<'C'
#include <openssl/evp.h>
#include <openssl/core_names.h>
#include <openssl/params.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
static void require(int ok) { if (!ok) abort(); }
static void array(const uint8_t *bytes, size_t len) {
    printf("[");
    for (size_t i = 0; i < len; i++) printf("0x%02x,", bytes[i]);
    printf("]");
}
static void aead(const EVP_CIPHER *cipher, int ccm, const uint8_t *key,
                 const uint8_t *iv, int iv_len, const uint8_t *aad, int aad_len,
                 const uint8_t *data, int len, int tag_len, uint8_t *encrypted, uint8_t *tag) {
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    require(ctx != NULL);
    int out = 0, final = 0;
    require(EVP_EncryptInit_ex(ctx, cipher, NULL, NULL, NULL) == 1);
    require(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, iv_len, NULL) == 1);
    if (ccm) require(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, tag_len, NULL) == 1);
    require(EVP_EncryptInit_ex(ctx, NULL, NULL, key, iv) == 1);
    if (ccm) require(EVP_EncryptUpdate(ctx, NULL, &out, NULL, len) == 1);
    require(EVP_EncryptUpdate(ctx, NULL, &out, aad, aad_len) == 1);
    require(EVP_EncryptUpdate(ctx, encrypted, &out, data, len) == 1);
    require(out == len);
    require(EVP_EncryptFinal_ex(ctx, encrypted + out, &final) == 1);
    require(final == 0);
    require(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, tag_len, tag) == 1);
    EVP_CIPHER_CTX_free(ctx);
}
int main(void) {
    uint8_t key[32], payload[31], data[20+8+13+16] = {0};
    for (int i = 0; i < 32; i++) key[i] = i;
    for (int i = 0; i < 31; i++) payload[i] = 0x20+i;
    for (int i = 0; i < 20; i++) data[i] = i;
    for (int i = 0; i < 13; i++) data[28+i] = 0x40+i;
    const uint8_t aad[] = {8,0x40,2,1,2,3,4,5,4,6,7,8,9,10,6,11,12,13,14,15,0,0};
    const uint8_t gcm_iv[] = {4,6,7,8,9,10,1,2,3,4,5,6};
    const uint8_t ccm_iv[] = {0,4,6,7,8,9,10,1,2,3,4,5,6};
    printf("const DATA_ANSWERS: [([u8; 31], [u8; 16]); 4] = [\n");
    for (int i = 0; i < 4; i++) {
        const EVP_CIPHER *cipher = i == 0 ? EVP_aes_128_ccm() : i == 1 ? EVP_aes_256_ccm() :
                                   i == 2 ? EVP_aes_128_gcm() : EVP_aes_256_gcm();
        uint8_t encrypted[31], tag[16] = {0};
        aead(cipher, i < 2, key, i < 2 ? ccm_iv : gcm_iv, i < 2 ? 13 : 12,
             aad, sizeof(aad), payload, sizeof(payload), i == 0 ? 8 : 16, encrypted, tag);
        printf("("); array(encrypted, sizeof(encrypted)); printf(","); array(tag, sizeof(tag)); printf("),\n");
    }
    printf("];\nconst BIP_ANSWERS: [[u8; 16]; 4] = [\n");
    for (int i = 0; i < 4; i++) {
        uint8_t tag[16], empty[1];
        if (i < 2) {
            EVP_MAC *mac = EVP_MAC_fetch(NULL, "CMAC", NULL);
            require(mac != NULL);
            EVP_MAC_CTX *ctx = EVP_MAC_CTX_new(mac);
            require(ctx != NULL);
            char cipher[] = "AES-128-CBC";
            if (i) memcpy(cipher, "AES-256-CBC", sizeof(cipher));
            OSSL_PARAM params[] = { OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_CIPHER, cipher, 0), OSSL_PARAM_construct_end() };
            require(EVP_MAC_init(ctx, key, i ? 32 : 16, params) == 1);
            require(EVP_MAC_update(ctx, data, i ? sizeof(data) : sizeof(data)-8) == 1);
            size_t len;
            require(EVP_MAC_final(ctx, tag, &len, sizeof(tag)) == 1 && len == 16);
            EVP_MAC_CTX_free(ctx);
            EVP_MAC_free(mac);
        } else {
            aead(i == 2 ? EVP_aes_128_gcm() : EVP_aes_256_gcm(), 0, key, gcm_iv, 12,
                 data, sizeof(data), empty, 0, 16, empty, tag);
        }
        array(tag, sizeof(tag)); printf(",\n");
    }
    printf("];\n");
    return 0;
}
C
# OpenSSL is only a development oracle, never a kernel or Rust dependency.
"$@" -std=c17 -O2 -Wall -Wextra -Werror $(pkg-config --cflags openssl) -c "$work/vectors.c" -o "$work/vectors.o"
"$@" "$work/vectors.o" $(pkg-config --libs openssl) -o "$work/vectors"
"$work/vectors"
