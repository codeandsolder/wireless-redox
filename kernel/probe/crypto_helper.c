// SPDX-License-Identifier: GPL-2.0-only
/* Generic synchronous Linux crypto and scatterlist ABI helpers.
 * All 802.11 cipher framing, key ownership and replay policy live in Rust.
 */
#include <crypto/aead.h>
#include <crypto/arc4.h>
#include <crypto/hash.h>
#include <linux/crc32.h>
#include <linux/err.h>
#include <linux/mm.h>
#include <linux/overflow.h>
#include <linux/scatterlist.h>
#include <linux/slab.h>
#include <linux/vmalloc.h>

enum wr_primitive { WR_CCM, WR_GCM, WR_CMAC, WR_ARC4 };

struct wr_crypto_workspace {
	void *request;
	size_t request_size;
	struct scatterlist *sg;
	unsigned int capacity;
	unsigned int used;
	unsigned int bytes;
	struct arc4_ctx arc4;
	u8 iv[16] __aligned(CRYPTO_MINALIGN);
};

int wireless_redox_crypto_key_new(unsigned int primitive, const u8 *key,
				  size_t len, unsigned int tag, void **out,
				  size_t *request_size);
void wireless_redox_crypto_key_free(unsigned int primitive, void *tfm);
int wireless_redox_crypto_workspace_new(size_t request_size, unsigned int capacity,
					struct wr_crypto_workspace **out);
void wireless_redox_crypto_workspace_free(struct wr_crypto_workspace *work);
void wireless_redox_crypto_reset(struct wr_crypto_workspace *work);
int wireless_redox_crypto_append(struct wr_crypto_workspace *work,
				 const u8 *bytes, size_t len);
int wireless_redox_crypto_aead(struct wr_crypto_workspace *work, void *tfm,
			      const u8 *iv, size_t iv_len, unsigned int assoc_len,
			      unsigned int body_len, bool decrypt);
int wireless_redox_crypto_hash_start(struct wr_crypto_workspace *work, void *tfm);
int wireless_redox_crypto_hash_update(struct wr_crypto_workspace *work,
				     const u8 *bytes, size_t len);
int wireless_redox_crypto_hash_finish(struct wr_crypto_workspace *work, u8 *tag);
int wireless_redox_crypto_arc4_start(struct wr_crypto_workspace *work, const u8 *seed);
int wireless_redox_crypto_arc4_update(struct wr_crypto_workspace *work, u8 *bytes, size_t len);
u32 wireless_redox_crypto_crc32(u32 state, const u8 *bytes, size_t len);

int wireless_redox_crypto_key_new(unsigned int primitive, const u8 *key,
				  size_t len, unsigned int tag, void **out,
				  size_t *request_size)
{
	int err;

	if (primitive == WR_ARC4) {
		if (!IS_REACHABLE(CONFIG_CRYPTO_LIB_ARC4))
			return -EOPNOTSUPP;
		*out = NULL;
		*request_size = 0;
		return 0;
	}
	if (len != 16 && len != 32)
		return -EINVAL;
	if (primitive == WR_CMAC) {
		struct crypto_shash *tfm = crypto_alloc_shash("cmac(aes)", 0, 0);

		if (IS_ERR(tfm))
			return PTR_ERR(tfm);
		err = crypto_shash_setkey(tfm, key, len);
		if (err) {
			crypto_free_shash(tfm);
			return err;
		}
		*out = tfm;
		*request_size = sizeof(struct shash_desc) + crypto_shash_descsize(tfm);
		return 0;
	}
	if (primitive == WR_CCM || primitive == WR_GCM) {
		struct crypto_aead *tfm = crypto_alloc_aead(
			primitive == WR_CCM ? "ccm(aes)" : "gcm(aes)",
			0, CRYPTO_ALG_ASYNC);

		if (IS_ERR(tfm))
			return PTR_ERR(tfm);
		err = crypto_aead_setkey(tfm, key, len);
		if (!err)
			err = crypto_aead_setauthsize(tfm, tag);
		if (err) {
			crypto_free_aead(tfm);
			return err;
		}
		*out = tfm;
		*request_size = sizeof(struct aead_request) + crypto_aead_reqsize(tfm);
		return 0;
	}
	return -EINVAL;
}

void wireless_redox_crypto_key_free(unsigned int primitive, void *tfm)
{
	if (!tfm)
		return;
	if (primitive == WR_CMAC)
		crypto_free_shash(tfm);
	else
		crypto_free_aead(tfm);
}

int wireless_redox_crypto_workspace_new(size_t request_size, unsigned int capacity,
					struct wr_crypto_workspace **out)
{
	struct wr_crypto_workspace *work;

	if (!capacity)
		return -EINVAL;
	work = kzalloc(sizeof(*work), GFP_KERNEL);
	if (!work)
		return -ENOMEM;
	/* ARC4-only workspaces need no transform-specific request. */
	work->request = kzalloc(max_t(size_t, request_size, 1), GFP_KERNEL);
	work->sg = kcalloc(capacity, sizeof(*work->sg), GFP_KERNEL);
	if (!work->request || !work->sg) {
		wireless_redox_crypto_workspace_free(work);
		return -ENOMEM;
	}
	work->request_size = request_size;
	work->capacity = capacity;
	sg_init_table(work->sg, capacity);
	*out = work;
	return 0;
}

void wireless_redox_crypto_workspace_free(struct wr_crypto_workspace *work)
{
	kfree_sensitive(work->request);
	kfree(work->sg);
	kfree_sensitive(work);
}

void wireless_redox_crypto_reset(struct wr_crypto_workspace *work)
{
	memzero_explicit(work->request, work->request_size);
	memzero_explicit(&work->arc4, sizeof(work->arc4));
	memzero_explicit(work->iv, sizeof(work->iv));
	/* Clear packet references before their Rust borrows end. */
	sg_init_table(work->sg, work->capacity);
	work->used = 0;
	work->bytes = 0;
}

int wireless_redox_crypto_append(struct wr_crypto_workspace *work,
				 const u8 *bytes, size_t len)
{
	if (len > UINT_MAX - work->bytes)
		return -EOVERFLOW;
	/* Slices may refer to a vmapped kernel stack, noncontiguous allocation
	 * or direct-map packet pages. Never feed an arbitrary slice to sg_set_buf.
	 */
	while (len) {
		struct page *page;
		unsigned int offset = offset_in_page(bytes);
		unsigned int count = min_t(size_t, len, PAGE_SIZE - offset);

		if (work->used == work->capacity)
			return -ENOSPC;
		if (is_vmalloc_or_module_addr(bytes))
			page = vmalloc_to_page(bytes);
		else if (virt_addr_valid(bytes))
			page = virt_to_page(bytes);
		else
			return -EFAULT;
		if (!page)
			return -EFAULT;
		sg_set_page(&work->sg[work->used++], page, count, offset);
		work->bytes += count;
		bytes += count;
		len -= count;
	}
	return 0;
}

int wireless_redox_crypto_aead(struct wr_crypto_workspace *work, void *opaque,
			      const u8 *iv, size_t iv_len, unsigned int assoc_len,
			      unsigned int body_len, bool decrypt)
{
	struct crypto_aead *tfm = opaque;
	struct aead_request *req = work->request;
	unsigned int tag = crypto_aead_authsize(tfm), extent, crypt_len;

	if (work->request_size < sizeof(*req) + crypto_aead_reqsize(tfm) ||
	    iv_len != crypto_aead_ivsize(tfm) || iv_len > sizeof(work->iv) ||
	    !work->used || check_add_overflow(body_len, tag, &extent) ||
	    check_add_overflow(extent, assoc_len, &extent) || extent != work->bytes)
		return -EINVAL;
	crypt_len = decrypt ? body_len + tag : body_len;
	memcpy(work->iv, iv, iv_len);
	sg_mark_end(&work->sg[work->used - 1]);
	aead_request_set_tfm(req, tfm);
	aead_request_set_callback(req, 0, NULL, NULL);
	/* In-place AEAD never writes the associated-data prefix. Only the
	 * payload and detached tag extents have exclusive writable borrows.
	 */
	aead_request_set_ad(req, assoc_len);
	aead_request_set_crypt(req, work->sg, work->sg, crypt_len, work->iv);
	return decrypt ? crypto_aead_decrypt(req) : crypto_aead_encrypt(req);
}

int wireless_redox_crypto_hash_start(struct wr_crypto_workspace *work, void *opaque)
{
	struct crypto_shash *tfm = opaque;
	struct shash_desc *desc = work->request;

	if (work->request_size < sizeof(*desc) + crypto_shash_descsize(tfm))
		return -ENOSPC;
	desc->tfm = tfm;
	return crypto_shash_init(desc);
}

int wireless_redox_crypto_hash_update(struct wr_crypto_workspace *work,
				     const u8 *bytes, size_t len)
{
	if (len > UINT_MAX)
		return -EOVERFLOW;
	return crypto_shash_update(work->request, bytes, len);
}

int wireless_redox_crypto_hash_finish(struct wr_crypto_workspace *work, u8 *tag)
{
	return crypto_shash_final(work->request, tag);
}

int wireless_redox_crypto_arc4_start(struct wr_crypto_workspace *work, const u8 *seed)
{
#if IS_REACHABLE(CONFIG_CRYPTO_LIB_ARC4)
	return arc4_setkey(&work->arc4, seed, 16);
#else
	return -EOPNOTSUPP;
#endif
}

int wireless_redox_crypto_arc4_update(struct wr_crypto_workspace *work, u8 *bytes, size_t len)
{
#if IS_REACHABLE(CONFIG_CRYPTO_LIB_ARC4)
	if (len > UINT_MAX)
		return -EOVERFLOW;
	if (len)
		arc4_crypt(&work->arc4, bytes, bytes, len);
	return 0;
#else
	return -EOPNOTSUPP;
#endif
}

u32 wireless_redox_crypto_crc32(u32 state, const u8 *bytes, size_t len)
{
	return crc32_le(state, bytes, len);
}
