// SPDX-License-Identifier: GPL-2.0-only
/* Only the kernel crypto boundary; v20 parsing and policy stay in Rust. */
#include <linux/cred.h>
#include <linux/key.h>
#include <linux/verification.h>

/*
 * Use the exact trust anchors from the target kernel source. Do not use
 * the system or secondary trust rings: their unrelated keys may sign
 * modules, but are not regulatory database authorities.
 */
static const u8 sforshee[] = {
#include "sforshee.hex"
};
static const u8 wens[] = {
#include "wens.hex"
};

static int regdb_key(struct key *ring, const u8 *cert, size_t len)
{
    key_ref_t key;

    key = key_create_or_update(make_key_ref(ring, true), "asymmetric",
                               NULL, cert, len,
                               KEY_POS_VIEW | KEY_POS_READ | KEY_POS_SEARCH |
                               KEY_USR_VIEW | KEY_USR_READ,
                               KEY_ALLOC_NOT_IN_QUOTA | KEY_ALLOC_BUILT_IN |
                               KEY_ALLOC_BYPASS_RESTRICTION);
    if (IS_ERR(key))
        return PTR_ERR(key);
    key_ref_put(key);
    return 0;
}

int wireless_redox_verify_regdb(const u8 *data, size_t size,
                                const u8 *signature, size_t sig_size);

int wireless_redox_verify_regdb(const u8 *data, size_t size,
                                const u8 *signature, size_t sig_size)
{
    struct key *ring;
    int ret;

    if (!data || !size || !signature || !sig_size)
        return -EINVAL;

    /* Private, unlinked trust ring; no user-writable keyring or fallback. */
    ring = keyring_alloc(".wireless_redox_regdb", GLOBAL_ROOT_UID,
                         GLOBAL_ROOT_GID, current_cred(),
                         KEY_POS_ALL & ~KEY_POS_SETATTR,
                         KEY_ALLOC_NOT_IN_QUOTA, NULL, NULL);
    if (IS_ERR(ring))
        return PTR_ERR(ring);

    ret = regdb_key(ring, sforshee, sizeof(sforshee));
    if (ret)
        goto out;
    ret = regdb_key(ring, wens, sizeof(wens));
    if (ret)
        goto out;

    ret = verify_pkcs7_signature(data, size, signature, sig_size, ring,
                                 VERIFYING_UNSPECIFIED_SIGNATURE, NULL, NULL);
out:
    key_put(ring);
    return ret;
}
