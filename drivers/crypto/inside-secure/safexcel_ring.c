// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright (C) 2017 Marvell
 *
 * Antoine Tenart <antoine.tenart@free-electrons.com>
 */

#include <linux/dma-mapping.h>
#include <linux/spinlock.h>

#include "safexcel.h"

int safexcel_init_ring_descriptors(struct safexcel_crypto_priv *priv,
				   struct safexcel_desc_ring *cdr,
				   struct safexcel_desc_ring *rdr)
{
	int i;
	struct safexcel_command_desc *cdesc;
	dma_addr_t atok;

	/* Actual command descriptor ring */
	cdr->offset = priv->config.cd_offset;
	cdr->base = dmam_alloc_coherent(priv->dev,
					cdr->offset * EIP197_DEFAULT_RING_SIZE,
					&cdr->base_dma, GFP_KERNEL);
	if (!cdr->base)
		return -ENOMEM;
	cdr->write = cdr->base;
	cdr->base_end = cdr->base + cdr->offset * (EIP197_DEFAULT_RING_SIZE - 1);
	cdr->read = cdr->base;

	/* Command descriptor shadow ring for storing additional token data */
	cdr->shoffset = priv->config.cdsh_offset;
	cdr->shbase = dmam_alloc_coherent(priv->dev,
					  cdr->shoffset *
					  EIP197_DEFAULT_RING_SIZE,
					  &cdr->shbase_dma, GFP_KERNEL);
	if (!cdr->shbase)
		return -ENOMEM;
	cdr->shwrite = cdr->shbase;
	cdr->shbase_end = cdr->shbase + cdr->shoffset *
					(EIP197_DEFAULT_RING_SIZE - 1);

	/*
	 * Populate command descriptors with physical pointers to shadow descs.
	 * Note that we only need to do this once if we don't overwrite them.
	 */
	cdesc = cdr->base;
	atok = cdr->shbase_dma;
	for (i = 0; i < EIP197_DEFAULT_RING_SIZE; i++) {
		if (priv->flags & EIP97_32BIT_DESC) {
			struct safexcel_command_desc32 *cdesc32 = (void *)cdesc;

			cdesc32->atok = cpu_to_le32(atok);
		} else {
			cdesc->atok_lo = cpu_to_le32(lower_32_bits(atok));
			cdesc->atok_hi = cpu_to_le32(upper_32_bits(atok));
		}
		cdesc = (void *)cdesc + cdr->offset;
		atok += cdr->shoffset;
	}

	rdr->offset = priv->config.rd_offset;
	/* Use shoffset for result token offset here */
	rdr->shoffset = priv->config.res_offset;
	rdr->base = dmam_alloc_coherent(priv->dev,
					rdr->offset * EIP197_DEFAULT_RING_SIZE,
					&rdr->base_dma, GFP_KERNEL);
	if (!rdr->base)
		return -ENOMEM;
	rdr->write = rdr->base;
	rdr->base_end = rdr->base + rdr->offset  * (EIP197_DEFAULT_RING_SIZE - 1);
	rdr->read = rdr->base;

	return 0;
}

inline int safexcel_select_ring(struct safexcel_crypto_priv *priv)
{
	return (atomic_inc_return(&priv->ring_used) % priv->config.rings);
}

static void *safexcel_ring_next_cwptr(struct safexcel_crypto_priv *priv,
				     struct safexcel_desc_ring *ring,
				     bool first,
				     struct safexcel_token **atoken)
{
	void *ptr = ring->write;

	if (first)
		*atoken = ring->shwrite;

	if ((ring->write == ring->read - ring->offset) ||
	    (ring->read == ring->base && ring->write == ring->base_end))
		return ERR_PTR(-ENOMEM);

	if (ring->write == ring->base_end) {
		ring->write = ring->base;
		ring->shwrite = ring->shbase;
	} else {
		ring->write += ring->offset;
		ring->shwrite += ring->shoffset;
	}

	return ptr;
}

static void *safexcel_ring_next_rwptr(struct safexcel_crypto_priv *priv,
				     struct safexcel_desc_ring *ring,
				     struct result_data_desc **rtoken)
{
	void *ptr = ring->write;

	/* Result token at relative offset shoffset */
	*rtoken = ring->write + ring->shoffset;

	if ((ring->write == ring->read - ring->offset) ||
	    (ring->read == ring->base && ring->write == ring->base_end))
		return ERR_PTR(-ENOMEM);

	if (ring->write == ring->base_end)
		ring->write = ring->base;
	else
		ring->write += ring->offset;

	return ptr;
}

void *safexcel_ring_next_rptr(struct safexcel_crypto_priv *priv,
			      struct safexcel_desc_ring *ring)
{
	void *ptr = ring->read;

	if (ring->write == ring->read)
		return ERR_PTR(-ENOENT);

	if (ring->read == ring->base_end)
		ring->read = ring->base;
	else
		ring->read += ring->offset;

	return ptr;
}

inline void *safexcel_ring_curr_rptr(struct safexcel_crypto_priv *priv,
				     int ring)
{
	struct safexcel_desc_ring *rdr = &priv->ring[ring].rdr;

	return rdr->read;
}

inline int safexcel_ring_first_rdr_index(struct safexcel_crypto_priv *priv,
					 int ring)
{
	struct safexcel_desc_ring *rdr = &priv->ring[ring].rdr;

	return (rdr->read - rdr->base) / rdr->offset;
}

inline int safexcel_ring_rdr_rdesc_index(struct safexcel_crypto_priv *priv,
					 int ring,
					 struct safexcel_result_desc *rdesc)
{
	struct safexcel_desc_ring *rdr = &priv->ring[ring].rdr;

	return ((void *)rdesc - rdr->base) / rdr->offset;
}

void safexcel_ring_rollback_wptr(struct safexcel_crypto_priv *priv,
				 struct safexcel_desc_ring *ring)
{
	if (ring->write == ring->read)
		return;

	if (ring->write == ring->base) {
		ring->write = ring->base_end;
		ring->shwrite = ring->shbase_end;
	} else {
		ring->write -= ring->offset;
		ring->shwrite -= ring->shoffset;
	}
}

struct safexcel_command_desc *safexcel_add_cdesc(struct safexcel_crypto_priv *priv,
						 int ring_id,
						 bool first, bool last,
						 dma_addr_t data, u32 data_len,
						 u32 full_data_len,
						 dma_addr_t context,
						 struct safexcel_token **atoken)
{
	struct safexcel_command_desc *cdesc;
	u32 options, header;

	cdesc = safexcel_ring_next_cwptr(priv, &priv->ring[ring_id].cdr,
					 first, atoken);
	if (IS_ERR(cdesc))
		return cdesc;

	cdesc->ctrl = le32_encode_bits(data_len, EIP197_DESC_PARTICLE_SIZE) |
		      le32_encode_bits(last, EIP197_DESC_LAST_SEG) |
		      le32_encode_bits(first, EIP197_DESC_FIRST_SEG);

	/*
	 * Note that the length here MUST be >0 or else the EIP(1)97
	 * may hang. Newer EIP197 firmware actually incorporates this
	 * fix already, but that doesn't help the EIP97 and we may
	 * also be running older firmware.
	 */
	options = EIP197_OPTION_MAGIC_VALUE | EIP197_OPTION_CTX_CTRL_IN_CMD;
	/*
	 * The EIP97 of the GRX500 recognizes a context by its address only and
	 * would go on with the old key after a change, so always load it.
	 */
	if (!(priv->flags & EIP97_32BIT_DESC))
		options |= EIP197_OPTION_64BIT_CTX | EIP197_OPTION_RC_AUTO;
	header = FIELD_PREP(EIP197_CONTROL_PACKET_LENGTH, full_data_len ?: 1) |
		 FIELD_PREP(EIP197_CONTROL_OPTIONS, options) |
		 FIELD_PREP(EIP197_CONTROL_TYPE, EIP197_TYPE_BCLA);

	if (priv->flags & EIP97_32BIT_DESC) {
		struct safexcel_command_desc32 *cdesc32 = (void *)cdesc;

		cdesc32->data = cpu_to_le32(data);
		if (first) {
			cdesc32->header = cpu_to_le32(header);
			cdesc32->context = cpu_to_le32(context |
						       EIP197_CONTEXT_SMALL);
		}

		return cdesc;
	}

	cdesc->rsvd = 0;
	cdesc->data_lo = cpu_to_le32(lower_32_bits(data));
	cdesc->data_hi = cpu_to_le32(upper_32_bits(data));

	if (first) {
		struct safexcel_control_data_desc *ctrl = &cdesc->control_data;

		ctrl->header = cpu_to_le32(header);
		ctrl->context_lo = cpu_to_le32(lower_32_bits(context) |
					       EIP197_CONTEXT_SMALL);
		ctrl->context_hi = cpu_to_le32(upper_32_bits(context));
	}

	return cdesc;
}

struct safexcel_result_desc *safexcel_add_rdesc(struct safexcel_crypto_priv *priv,
						int ring_id,
						bool first, bool last,
						dma_addr_t data, u32 len)
{
	struct safexcel_result_desc *rdesc;
	struct result_data_desc *rtoken;

	rdesc = safexcel_ring_next_rwptr(priv, &priv->ring[ring_id].rdr,
					 &rtoken);
	if (IS_ERR(rdesc))
		return rdesc;

	/* Assume overflow errors - HW will clear if not the case */
	rdesc->ctrl = le32_encode_bits(len, EIP197_DESC_PARTICLE_SIZE) |
		      cpu_to_le32(EIP197_RD_DESC_OVERFLOW |
				  EIP197_RD_BUF_OVERFLOW) |
		      le32_encode_bits(last, EIP197_DESC_LAST_SEG) |
		      le32_encode_bits(first, EIP197_DESC_FIRST_SEG) |
		      le32_encode_bits(EIP197_RD64_RESULT_SIZE,
				       EIP197_RD_RESULT_SIZE);
	if (priv->flags & EIP97_32BIT_DESC) {
		struct safexcel_result_desc32 *rdesc32 = (void *)rdesc;

		rdesc32->data = cpu_to_le32(data);
	} else {
		rdesc->rsvd = 0;
		rdesc->data_lo = cpu_to_le32(lower_32_bits(data));
		rdesc->data_hi = cpu_to_le32(upper_32_bits(data));
	}

	/* Clear length and assume errors - HW will clear if not the case */
	rtoken->status = cpu_to_le32(EIP197_RESULT_ERROR_CODE);

	return rdesc;
}
