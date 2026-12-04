// SPDX-License-Identifier: GPL-2.0-only
// Compile the original pinned Connac3 key TLV encoder with minimal host stubs.
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>

typedef uint8_t u8;
typedef uint16_t __le16;
#define __packed __attribute__((packed))
#define ETH_ALEN 6
#define container_of(ptr, type, member) ((type *)((char *)(ptr) - offsetof(type, member)))
enum {
    WLAN_CIPHER_SUITE_WEP40 = 1, WLAN_CIPHER_SUITE_WEP104,
    WLAN_CIPHER_SUITE_TKIP, WLAN_CIPHER_SUITE_AES_CMAC,
    WLAN_CIPHER_SUITE_CCMP, WLAN_CIPHER_SUITE_CCMP_256,
    WLAN_CIPHER_SUITE_GCMP, WLAN_CIPHER_SUITE_GCMP_256, WLAN_CIPHER_SUITE_SMS4
};
enum set_key_cmd { SET_KEY, DISABLE_KEY };
enum { STA_REC_KEY_V3 = 0x27 };

#include "definitions.inc"

struct mt76_wcid { u8 idx, link_id; };
struct mt76_connac_sta_key_conf { u8 key[32], keyidx; };
struct ieee80211_key_conf { int cipher; u8 keyidx, keylen, key[32]; };
struct mt792x_vif;
struct mt792x_sta { struct mt792x_vif *vif; };
struct mt792x_bss_conf { struct { u8 idx; } mt76; };
struct mt792x_vif { struct mt792x_sta sta; struct mt792x_bss_conf bss; };
struct ieee80211_link_sta { u8 addr[6]; };
struct ieee80211_bss_conf { u8 bssid[6]; };
struct ieee80211_sta { struct mt792x_sta drv_priv; struct ieee80211_link_sta link; };
struct ieee80211_vif { struct mt792x_vif drv_priv; struct ieee80211_bss_conf link; };
struct tlv { __le16 tag, len; } __packed;
struct sk_buff { struct sta_rec_sec_uni sec; };
static struct mt792x_bss_conf *mt792x_vif_to_link(struct mt792x_vif *vif, u8 link)
{
    (void)link;
    return &vif->bss;
}
static struct ieee80211_link_sta *mt792x_sta_to_link_sta(struct ieee80211_vif *vif, struct ieee80211_sta *sta, u8 link)
{
    (void)vif;
    (void)link;
    return &sta->link;
}
static struct ieee80211_bss_conf *mt792x_vif_to_bss_conf(struct ieee80211_vif *vif, u8 link)
{
    (void)link;
    return &vif->link;
}
static struct tlv *mt76_connac_mcu_add_tlv(struct sk_buff *skb, __le16 tag, __le16 len)
{
    memset(&skb->sec, 0, sizeof(skb->sec));
    skb->sec.tag = tag;
    skb->sec.len = len;
    return (struct tlv *)&skb->sec;
}
#include "helpers.inc"

int main(void)
{
    static const int ciphers[] = {
        WLAN_CIPHER_SUITE_TKIP, WLAN_CIPHER_SUITE_CCMP,
        WLAN_CIPHER_SUITE_CCMP_256, WLAN_CIPHER_SUITE_GCMP,
        WLAN_CIPHER_SUITE_GCMP_256,
    };
    static const u8 lengths[] = {32, 16, 32, 16, 32};
    const u8 address[6] = {2, 1, 2, 3, 4, 5};
    _Static_assert(sizeof(struct sta_rec_sec_uni) == 68, "packed KEY_V3");
    for (u8 bss = 0; bss < 4; ++bss)
        for (size_t cipher = 0; cipher < sizeof(ciphers)/sizeof(ciphers[0]); ++cipher)
            for (unsigned int pairwise = 0; pairwise < 2; ++pairwise)
                for (u8 index = 0; index < (pairwise ? 2 : 4); ++index) {
                    struct ieee80211_vif vif = {0};
                    struct ieee80211_sta sta = {0};
                    struct mt76_wcid wcid = {.idx = pairwise ? 1 : (u8)(19-bss)};
                    struct mt76_connac_sta_key_conf key_conf = {0};
                    struct ieee80211_key_conf key = {
                        .cipher = ciphers[cipher], .keyidx = index, .keylen = lengths[cipher],
                    };
                    struct sk_buff skb = {0};
                    vif.drv_priv.bss.mt76.idx = bss;
                    vif.drv_priv.sta.vif = &vif.drv_priv;
                    sta.drv_priv.vif = &vif.drv_priv;
                    memcpy(sta.link.addr, address, sizeof(address));
                    memcpy(vif.link.bssid, address, sizeof(address));
                    for (u8 i = 0; i < key.keylen; ++i)
                        key.key[i] = i;
                    for (unsigned int remove = 0; remove < 2; ++remove) {
                        if (mt7925_mcu_sta_key_tlv(&wcid, &key_conf, &skb, &key,
                                remove ? DISABLE_KEY : SET_KEY,
                                pairwise ? &sta.drv_priv : &vif.drv_priv.sta))
                            return EXIT_FAILURE;
                        if (fwrite(&skb.sec, sizeof(skb.sec), 1, stdout) != 1)
                            return EXIT_FAILURE;
                    }
                }
    return fflush(stdout) == EOF ? EXIT_FAILURE : EXIT_SUCCESS;
}
