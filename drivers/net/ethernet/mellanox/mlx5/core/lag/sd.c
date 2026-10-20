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

/* SD LAG integration is optional. If LAG isn't available on this device
 * (e.g. lag caps are off), or registering secondaries fails, just warn
 * and continue - SD can operate without the LAG-side bookkeeping.
 */
static void mlx5_lag_sd_join_primary(struct mlx5_core_dev *primary,
				     u32 group_id)
{
	struct mlx5_core_dev *pos, *to;
	struct mlx5_lag *ldev;
	struct lag_fn *fn;
	int err;
	int i;

	mlx5_devcom_comp_assert_locked(primary->priv.hca_devcom_comp);

	ldev = mlx5_lag_dev(primary);
	if (!ldev) {
		sd_warn(primary, "%s: no ldev (LAG caps off?), skipping\n",
			__func__);
		return;
	}

	mutex_lock(&ldev->lock);
	fn = mlx5_lag_fn_by_dev(ldev, primary);
	if (!fn) {
		sd_warn(primary, "%s: primary not registered in ldev, skipping\n",
			__func__);
		goto out;
	}
	if (fn->group_id)
		goto out;

	fn->group_id = group_id;

	mlx5_sd_for_each_secondary(i, primary, pos) {
		err = mlx5_ldev_add_mdev(ldev, pos, group_id);
		if (err) {
			sd_warn(primary, "%s: failed to add secondary %s to ldev: %d\n",
				__func__, dev_name(pos->device), err);
			goto err;
		}
	}

out:
	mutex_unlock(&ldev->lock);
	return;

err:
	to = pos;
	mlx5_sd_for_each_secondary_to(i, primary, to, pos)
		mlx5_ldev_remove_mdev(ldev, pos);
	fn->group_id = 0;
	mutex_unlock(&ldev->lock);
}

static void mlx5_lag_sd_leave_primary(struct mlx5_core_dev *primary)
{
	struct mlx5_core_dev *pos;
	struct mlx5_lag *ldev;
	struct lag_fn *fn;
	int i;

	mlx5_devcom_comp_assert_locked(primary->priv.hca_devcom_comp);

	ldev = mlx5_lag_dev(primary);
	if (!ldev)
		return;

	mutex_lock(&ldev->lock);
	mlx5_sd_for_each_secondary(i, primary, pos)
		mlx5_ldev_remove_mdev(ldev, pos);

	fn = mlx5_lag_fn_by_dev(ldev, primary);
	if (fn)
		fn->group_id = 0;
	mutex_unlock(&ldev->lock);
}

static struct mlx5_devcom_comp_dev *
mlx5_lag_sd_hca_comp_get(struct mlx5_core_dev *dev)
{
	struct mlx5_devcom_comp_dev *sd_devcom = mlx5_sd_get_devcom(dev);
	struct mlx5_devcom_comp_dev *comp;

	mlx5_devcom_comp_read_lock(sd_devcom);
	comp = mlx5_devcom_comp_dev_get(mlx5_lag_sd_get_hca_comp(dev));
	mlx5_devcom_comp_read_unlock(sd_devcom);
	return comp;
}

void mlx5_lag_sd_join(struct mlx5_core_dev *dev, u32 group_id)
{
	struct mlx5_devcom_comp_dev *sd_devcom = mlx5_sd_get_devcom(dev);
	struct mlx5_devcom_comp_dev *comp;
	struct mlx5_core_dev *primary;

	comp = mlx5_lag_sd_hca_comp_get(dev);
	if (!comp)
		return;

	mlx5_devcom_comp_lock(comp);
	mlx5_devcom_comp_lock(sd_devcom);
	primary = mlx5_sd_get_primary(dev);
	if (primary && mlx5_sd_group_is_up(primary))
		mlx5_lag_sd_join_primary(primary, group_id);
	mlx5_devcom_comp_unlock(sd_devcom);
	mlx5_devcom_comp_unlock(comp);
	mlx5_devcom_comp_dev_put(comp);
}

void mlx5_lag_sd_leave(struct mlx5_core_dev *dev)
{
	struct mlx5_devcom_comp_dev *sd_devcom = mlx5_sd_get_devcom(dev);
	struct mlx5_devcom_comp_dev *comp;
	struct mlx5_core_dev *primary;

	comp = mlx5_lag_sd_hca_comp_get(dev);
	if (!comp)
		return;

	mlx5_devcom_comp_lock(comp);
	mlx5_devcom_comp_lock(sd_devcom);
	primary = mlx5_sd_get_primary(dev);
	if (primary)
		mlx5_lag_sd_leave_primary(primary);
	mlx5_devcom_comp_unlock(sd_devcom);
	mlx5_devcom_comp_unlock(comp);
	mlx5_devcom_comp_dev_put(comp);
}
