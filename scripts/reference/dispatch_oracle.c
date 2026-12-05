// SPDX-License-Identifier: GPL-2.0-only
// Minimal adapter for the extracted original cfg80211 key validation functions.
#include <stdbool.h>
#include <stdint.h>
#include <errno.h>
#include <stdio.h>
typedef uint8_t u8;
typedef uint32_t u32;
#include "types.inc"
#define WLAN_CIPHER_SUITE_WEP40        0x000fac01
#define WLAN_CIPHER_SUITE_TKIP         0x000fac02
#define WLAN_CIPHER_SUITE_CCMP         0x000fac04
#define WLAN_CIPHER_SUITE_WEP104       0x000fac05
#define WLAN_CIPHER_SUITE_AES_CMAC     0x000fac06
#define WLAN_CIPHER_SUITE_GCMP         0x000fac08
#define WLAN_CIPHER_SUITE_GCMP_256     0x000fac09
#define WLAN_CIPHER_SUITE_CCMP_256     0x000fac0a
#define WLAN_CIPHER_SUITE_BIP_GMAC_128 0x000fac0b
#define WLAN_CIPHER_SUITE_BIP_GMAC_256 0x000fac0c
#define WLAN_CIPHER_SUITE_BIP_CMAC_256 0x000fac0d
#define WLAN_KEY_LEN_WEP40 5
#define WLAN_KEY_LEN_WEP104 13
#define WLAN_KEY_LEN_TKIP 32
#define WLAN_KEY_LEN_CCMP 16
#define WLAN_KEY_LEN_CCMP_256 32
#define WLAN_KEY_LEN_GCMP 16
#define WLAN_KEY_LEN_GCMP_256 32
#define WLAN_KEY_LEN_AES_CMAC 16
#define WLAN_KEY_LEN_BIP_GMAC_128 16
#define WLAN_KEY_LEN_BIP_GMAC_256 32
#define WLAN_KEY_LEN_BIP_CMAC_256 32
#define WIPHY_FLAG_IBSS_RSN 1
struct wiphy { const u32 *cipher_suites; int n_cipher_suites; unsigned flags; bool ext_key, beacon; };
struct cfg80211_registered_device { struct wiphy wiphy; };
struct wireless_dev { enum nl80211_iftype iftype; };
struct key_params { u32 cipher; enum nl80211_key_mode mode; int key_len,seq_len; const u8 *seq,*ltf_keyseed; };
static bool wiphy_ext_feature_isset(const struct wiphy *w, enum nl80211_ext_feature_index index)
{
    switch(index) {
    case NL80211_EXT_FEATURE_EXT_KEY_ID: return w->ext_key;
    case NL80211_EXT_FEATURE_BEACON_PROTECTION: return w->beacon;
    default: return false;
    }
}
#include "functions.inc"
int main(void)
{
    const u32 ciphers[] = {0x000fac01,0x000fac02,0x000fac04,0x000fac05,0x000fac08,0x000fac09,0x000fac0a,0x000fac06,0x000fac0b,0x000fac0c,0x000fac0d};
    const int lengths[]={0,5,13,16,32,33};
    const int sequences[]={-1,0,5,6,7};
    const u8 mac[6]={2,0,0,0,0,1};
    struct wireless_dev wdev={.iftype=NL80211_IFTYPE_STATION};
    for (unsigned caps=0;caps<8;caps++) {
        struct cfg80211_registered_device rdev={.wiphy={.cipher_suites=ciphers,.n_cipher_suites=(caps&4)?11:7,.ext_key=!!(caps&1),.beacon=!!(caps&2)}};
        for (unsigned cipher=0;cipher<11;cipher++)
        for (int index=0;index<9;index++)
        for (unsigned pairwise=0;pairwise<2;pairwise++)
        for (unsigned mode=0;mode<3;mode++)
        for (unsigned len=0;len<6;len++)
        for (unsigned seq=0;seq<5;seq++) {
            struct key_params params={.cipher=ciphers[cipher],.mode=(enum nl80211_key_mode)mode,.key_len=lengths[len],.seq_len=sequences[seq],.seq=sequences[seq]<0?NULL:mac};
            int result=cfg80211_validate_key_settings(&rdev,&wdev,&params,index,pairwise,pairwise?mac:NULL);
            printf("%d\n",result);
        }
    }
    return 0;
}
