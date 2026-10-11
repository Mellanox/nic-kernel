// SPDX-License-Identifier: GPL-2.0 OR Linux-OpenIB
/* Copyright (c) 2026, NVIDIA CORPORATION & AFFILIATES. All rights reserved. */

#include <linux/mlx5/driver.h>
#include "mlx5_core.h"
#include "lag.h"
#include "lib/devcom.h"
#include "lib/sd.h"

struct mlx5_devcom_comp_dev *
mlx5_lag_sd_get_hca_comp(struct mlx5_core_dev *dev)
{
	struct mlx5_core_dev *primary;

	if (dev->priv.hca_devcom_comp)
		return dev->priv.hca_devcom_comp;

	mlx5_devcom_comp_assert_read_held(mlx5_sd_get_devcom(dev));
	primary = mlx5_sd_get_primary(dev);
	return primary ? primary->priv.hca_devcom_comp : NULL;
}
