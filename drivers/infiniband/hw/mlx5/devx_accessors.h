/* SPDX-License-Identifier: GPL-2.0 OR Linux-OpenIB */
/*
 * Copyright (c) 2026, NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 */

#ifndef _MLX5_IB_DEVX_ACCESSORS_H
#define _MLX5_IB_DEVX_ACCESSORS_H

#include <linux/build_bug.h>
#include <linux/mlx5/device.h>
#include <linux/mlx5/mlx5_ifc.h>

/*
 * Bounds-safe accessors for DEVX command buffers.
 *
 * cmd_in / cmd_out are supplied by userspace, and the uverbs layer only
 * guarantees they are at least the generic general_obj_{in,out}_cmd_hdr.
 * Accessing a command-specific field beyond that header with a raw
 * MLX5_GET/SET/ADDR_OF can therefore cause an OOB access of a short user
 * buffer.
 *
 * Throughout devx.c use only DEVX_* macros for all buffer accesses; these
 * macros ensure there is no OOB access to user provided buffers. The first
 * argument selects the buffer kind:
 *
 *   DEVX_IN     - User input buffer. Every access is bounds checked at
 *                 runtime against the buffer length. All accesses should be
 *                 before the FW command is executed.
 *                 Takes a struct devx_in pointer (ptr, len, err):
 *                     DEVX_GET(DEVX_IN, in, typ, fld)
 *                 On an out-of-bounds access sets in->err = -EINVAL and
 *                 returns 0. in->err is never cleared once set, and the
 *                 devx_cmd_*() wrappers refuse to issue a command while it
 *                 is set. Check err directly only where 0 is a valid value.
 *
 *   DEVX_OUT    - User output buffer. Compile-time bound only; the length
 *                 is validated up front by devx_obj_out_min_len() before
 *                 the FW command is executed. A read past that bound must
 *                 be added to __devx_out_bound() and devx_obj_out_min_len().
 *
 *   DEVX_KERNEL - Kernel-allocated buffer, no bounds check.
 */

#define DEVX_OUT_HDR_SZ MLX5_ST_SZ_BYTES(general_obj_out_cmd_hdr)

/**
 * struct devx_in - user input buffer descriptor for DEVX_IN accessors
 * @ptr: pointer to the user input buffer
 * @len: buffer length in bytes
 * @err: set to -EINVAL on OOB access
 *
 * Initialize once per function and pass to all DEVX_IN accessor calls.
 */
struct devx_in {
	void *ptr;
	u32   len;
	int   err;
};

/*
 * Minimum buffer size in bytes to safely access 'fld': the field's end bit
 * rounded up to the unit 'acc' the access loads or stores.
 */
#define __devx_end(typ, fld, acc)					       \
	(ALIGN(__mlx5_bit_off(typ, fld) + __mlx5_bit_sz(typ, fld),	       \
	       BITS_PER_TYPE(acc)) / BITS_PER_BYTE)

/* MLX5_GET/MLX5_SET load or store a dword */
#define __devx_end32(typ, fld)	__devx_end(typ, fld, u32)
/* a memcpy of the field touches only its own bytes */
#define __devx_end8(typ, fld)	__devx_end(typ, fld, u8)

#define __devx_out_bound(typ)						       \
	(__builtin_types_compatible_p(struct mlx5_ifc_##typ##_bits,	       \
				      struct mlx5_ifc_create_psv_out_bits) ?   \
		__devx_end32(create_psv_out, psv0_index) :		       \
	 __builtin_types_compatible_p(struct mlx5_ifc_##typ##_bits,	       \
			struct mlx5_ifc_create_scheduling_element_out_bits) ?  \
		__devx_end32(create_scheduling_element_out,		       \
			     scheduling_element_id) :			       \
		DEVX_OUT_HDR_SZ)

static inline u32 devx_obj_out_min_len(u16 opcode)
{
	switch (opcode) {
	case MLX5_CMD_OP_CREATE_PSV:
		return __devx_out_bound(create_psv_out);
	case MLX5_CMD_OP_CREATE_SCHEDULING_ELEMENT:
		return __devx_out_bound(create_scheduling_element_out);
	default:
		return DEVX_OUT_HDR_SZ;
	}
}

/* DEVX_IN: runtime bounds check against struct devx_in */
#define __DEVX_GET_DEVX_IN(s, typ, fld) ({				       \
	u32 __val = 0;							       \
	if (__devx_end32(typ, fld) > (s)->len)				       \
		(s)->err = -EINVAL;					       \
	else								       \
		__val = MLX5_GET(typ, (s)->ptr, fld);			       \
	__val;								       \
})

#define __DEVX_SET_DEVX_IN(s, typ, fld, v) do {				       \
	if (__devx_end32(typ, fld) > (s)->len)				       \
		(s)->err = -EINVAL;					       \
	else								       \
		MLX5_SET(typ, (s)->ptr, fld, v);			       \
} while (0)

/* DEVX_OUT: compile-time bound only; cmd_out_len is validated up front */
#define __DEVX_GET_DEVX_OUT(p, typ, fld) ({				       \
	BUILD_BUG_ON_MSG(__devx_end32(typ, fld) > __devx_out_bound(typ),       \
			 "'" #fld "' is beyond the validated output "	       \
			 "bound - add it to __devx_out_bound() and "	       \
			 "devx_obj_out_min_len() so cmd_out_len is "	       \
			 "checked up front");				       \
	MLX5_GET(typ, p, fld);						       \
})

/* DEVX_KERNEL: kernel-allocated buffer, size guaranteed; no check */
#define __DEVX_GET_DEVX_KERNEL(p, typ, fld)      MLX5_GET(typ, p, fld)
#define __DEVX_SET_DEVX_KERNEL(p, typ, fld, v)   MLX5_SET(typ, p, fld, v)
#define __DEVX_SET64_DEVX_KERNEL(p, typ, fld, v) MLX5_SET64(typ, p, fld, v)
#define __DEVX_ADDR_OF_DEVX_KERNEL(p, typ, fld)  MLX5_ADDR_OF(typ, p, fld)

#define __DEVX_MEMCPY_DEVX_IN_TO_DEVX_KERNEL(s, styp, sfld, dp, dtyp, dfld)  \
	do {								       \
		if (__devx_end8(styp, sfld) > (s)->len)			       \
			(s)->err = -EINVAL;				       \
		else							       \
			memcpy(MLX5_ADDR_OF(dtyp, dp, dfld),		       \
			       MLX5_ADDR_OF(styp, (s)->ptr, sfld),	       \
			       MLX5_FLD_SZ_BYTES(styp, sfld));		       \
	} while (0)

/*
 * Public API. First arg is the buffer kind (DEVX_IN / DEVX_OUT / DEVX_KERNEL),
 * second is the buffer pointer:
 *   DEVX_IN:     struct devx_in *
 *   DEVX_OUT:    plain void * output buffer
 *   DEVX_KERNEL: any pointer to a kernel-allocated buffer
 */
#define DEVX_GET(kind, buf, typ, fld)      __DEVX_GET_##kind(buf, typ, fld)
#define DEVX_SET(kind, buf, typ, fld, v)   __DEVX_SET_##kind(buf, typ, fld, v)
#define DEVX_SET64(kind, buf, typ, fld, v) __DEVX_SET64_##kind(buf, typ, fld, v)
#define DEVX_ADDR_OF(kind, buf, typ, fld)  __DEVX_ADDR_OF_##kind(buf, typ, fld)

/*
 * DEVX_MEMCPY: bounds-checked copy between two DEVX buffers.
 * Each side takes its own kind tag immediately before its buffer pointer.
 */
#define DEVX_MEMCPY(src_kind, s, styp, sfld, dst_kind, dp, dtyp, dfld)	       \
	__DEVX_MEMCPY_##src_kind##_TO_##dst_kind(s, styp, sfld, dp, dtyp, dfld)

#endif /* _MLX5_IB_DEVX_ACCESSORS_H */
