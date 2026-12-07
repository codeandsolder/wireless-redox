#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Extract the original Linux BIP code. Crypto shims capture the exact
# authenticated input rather than reimplementing AES in the test oracle.
set -eu
archive=$(realpath "${1:?backports archive required}")
printf '%s  %s\n' 6ec76a4cb0988b5382b2fc5053610a56ada90b8ef6a5a4f2807cd433badb9454 "$archive" | sha256sum --check --status
scratch=$(realpath "${2:?scratch directory required}")
target=$(realpath -m "${3:?Cargo target directory required}")
shift 3
: "${1:?configured compiler command required}"
repo=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
work=$(mktemp -d "$scratch/bip-parity.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT HUP INT TERM
for source in wpa aes_cmac aes_gmac; do
    tar --zstd -xOf "$archive" "backports-7.2/net/mac80211/$source.c" > "$work/$source.c"
done
cat > "$work/oracle.c" <<'C'
#include <stdint.h>
#include <stdbool.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <errno.h>
typedef uint8_t u8;
typedef uint16_t u16;
typedef uint64_t u64;
typedef uint16_t __le16;
#define ETH_ALEN 6
#define IEEE80211_FCTL_RETRY 0x0800
#define IEEE80211_FCTL_PM 0x1000
#define IEEE80211_FCTL_MOREDATA 0x2000
#define AES_BLOCK_SIZE 16
#define IEEE80211_CMAC_256_MIC_LEN 16
#define IEEE80211_GMAC_MIC_LEN 16
#define GMAC_AAD_LEN 20
#define GMAC_NONCE_LEN 12
#define GFP_ATOMIC 0
struct ieee80211_hdr { __le16 frame_control,duration; u8 addrs[18]; __le16 seq; };
struct sk_buff { u8 *data; };
static __le16 cpu_to_le16(u16 v){return v;}
static void put_unaligned(__le16 v,__le16 *p){memcpy(p,&v,2);}
static bool ieee80211_is_beacon(__le16 fc){return (fc&0xfc)==0x80;}
static void emit(const void *p,size_t n){if(fwrite(p,1,n,stdout)!=n)exit(2);}
struct aes_cmac_ctx { int dummy; };
struct aes_cmac_key { int dummy; };
static void aes_cmac_init(struct aes_cmac_ctx *ctx,const struct aes_cmac_key *key){(void)ctx;(void)key;}
static void aes_cmac_update(struct aes_cmac_ctx *ctx,const u8 *p,size_t n){(void)ctx;emit(p,n);}
static void aes_cmac_final(struct aes_cmac_ctx *ctx,u8 *out){(void)ctx;memset(out,0,16);}
struct scatterlist { const void *p; size_t len; };
struct crypto_aead { int dummy; };
struct aead_request { struct scatterlist *sg; unsigned int ad; u8 *iv; };
static size_t crypto_aead_reqsize(struct crypto_aead *tfm){(void)tfm;return 0;}
static void *kzalloc(size_t n,int flags){(void)flags;return calloc(1,n);}
static void kfree_sensitive(void *p){free(p);}
static void sg_init_table(struct scatterlist *sg,unsigned int n){memset(sg,0,n*sizeof(*sg));}
static void sg_set_buf(struct scatterlist *sg,const void *p,size_t len){sg->p=p;sg->len=len;}
static void aead_request_set_tfm(struct aead_request *r,struct crypto_aead *tfm){(void)r;(void)tfm;}
static void aead_request_set_crypt(struct aead_request *r,struct scatterlist *src,struct scatterlist *dst,unsigned int n,u8 *iv){(void)dst;(void)n;r->sg=src;r->iv=iv;}
static void aead_request_set_ad(struct aead_request *r,unsigned int n){r->ad=n;}
static int crypto_aead_encrypt(struct aead_request *r){
    emit(r->iv,12);
    size_t left=r->ad;
    for(unsigned int i=0;left;i++){size_t n=r->sg[i].len;if(n>left)return -EINVAL;emit(r->sg[i].p,n);left-=n;}
    return 0;
}
#define AAD_LEN 20
C
sed -n '/^static void bip_aad(/,/^}/p; /^static inline void bip_ipn_set64(/,/^}/p; /^static inline void bip_ipn_swap(/,/^}/p' "$work/wpa.c" >> "$work/oracle.c"
sed -n '/^static const u8 zero\[/p; /^void ieee80211_aes_cmac(/,/^}/p' "$work/aes_cmac.c" >> "$work/oracle.c"
sed -n '/^int ieee80211_aes_gmac(/,/^}/p' "$work/aes_gmac.c" >> "$work/oracle.c"
cat >> "$work/oracle.c" <<'C'
int main(void){
    u8 prefix[12], frame[512], aad[20], nonce[12];
    size_t got;
    while((got=fread(prefix,1,sizeof(prefix),stdin))!=0){
        if(got!=sizeof(prefix)||prefix[0]>3)return 1;
        size_t len=prefix[2]|((size_t)prefix[3]<<8);
        if(len<26||len>sizeof(frame)-26||fread(frame,1,len,stdin)!=len)return 1;
        u64 pn=0;for(unsigned i=0;i<8;i++)pn|=(u64)prefix[4+i]<<(8*i);
        unsigned mic_len=prefix[0]==0?8:16;
        u8 *mmie=frame+len;
        memset(mmie,0,10+mic_len);
        mmie[0]=76;mmie[1]=8+mic_len;mmie[2]=prefix[1];
        bip_ipn_set64(mmie+4,pn);
        struct sk_buff skb={.data=frame};
        bip_aad(&skb,aad);
        if(prefix[0]<2){
            struct aes_cmac_key key={0};
            ieee80211_aes_cmac(&key,aad,frame+24,len-24+10+mic_len,mmie+10,mic_len);
        }else{
            memcpy(nonce,frame+10,6);bip_ipn_swap(nonce+6,mmie+4);
            struct crypto_aead tfm={0};
            if(ieee80211_aes_gmac(&tfm,aad,nonce,frame+24,len-24+10+mic_len,mmie+10))return 1;
        }
        emit(mmie,10+mic_len);
    }
    return ferror(stdin)||fflush(stdout)==EOF;
}
C
. "$repo/scripts/reference/build-oracle.sh"
compile_oracle "$work" "$work/oracle.c" oracle "$@" -std=c17 -O2 -Wall -Wextra -Werror
link_oracle "$work" oracle "$@"
cd "$repo"
cargo run --quiet --locked --offline --target-dir "$target" -p wireless-mac80211 --example bip_reference -- "$work/input" > "$work/rust-values"
"$work/oracle" < "$work/input" > "$work/c-values"
require_oracle_evidence "$work/c-values" "$work/rust-values"
cmp "$work/c-values" "$work/rust-values"
echo "Matched 16,384 original C BIP AAD, GMAC nonce, masked body and MMIE transcripts."
