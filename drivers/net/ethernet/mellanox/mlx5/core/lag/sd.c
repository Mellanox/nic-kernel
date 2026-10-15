// SPDX-License-Identifier: GPL-2.0 OR Linux-OpenIB
/* Copyright (c) 2026, NVIDIA CORPORATION & AFFILIATES. All rights reserved. */

#include <linux/mlx5/driver.h>
#include "mlx5_core.h"
#include "lag.h"
#include "eswitch.h"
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

/* All SD members must have completed esw_offloads_enable (i.e., reached
 * mlx5_esw_offloads_devcom_init) and become eswitch-peers of the primary.
 * Until then, mlx5_eswitch_is_peer() returns false for the not-yet-paired
 * member and shared_fdb_supported_filter would reject. When all PFs transition
 * in parallel, only the last one to finish sees all members paired; for the
 * earlier ones this returns false.
 */
static bool mlx5_lag_sd_all_paired(struct mlx5_core_dev *primary)
{
	struct mlx5_eswitch *primary_esw = primary->priv.eswitch;
	struct mlx5_core_dev *pos;
	int i;

	mlx5_sd_for_each_secondary(i, primary, pos) {
		if (!mlx5_eswitch_is_peer(primary_esw, pos->priv.eswitch))
			return false;
	}
	return true;
}

/* Create the group's shared FDB, rescanning the members' auxiliary
 * devices. A member doesn't detach or unregister them under it: the shared
 * FDB is destroyed by mlx5_lag_disable_change() of any member changing its
 * E-switch mode, from mlx5_devlink_eswitch_mode_set() or
 * mlx5_eswitch_disable(), with the HCA devcom held for read and the SD
 * devcom for write. A member rescans them only inside its own mode change
 * window, which holds the SD devcom for read.
 */
static void mlx5_lag_sd_activate_shared_fdb(struct mlx5_lag *ldev,
					    struct mlx5_core_dev *dev)
{
	struct mlx5_devcom_comp_dev *sd_devcom = mlx5_sd_get_devcom(dev);
	struct mlx5_core_dev *primary, *pos;
	struct lag_fn *fn;
	u32 group_id;
	int err;
	int i;

	if (!sd_devcom)
		return;

	mlx5_devcom_comp_lock(sd_devcom);
	primary = mlx5_sd_get_primary(dev);
	if (!primary)
		goto unlock_devcom;

	mutex_lock(&ldev->lock);

	fn = mlx5_lag_fn_by_dev(ldev, primary);
	if (!fn || !fn->group_id || fn->sd_fdb_active)
		goto unlock;
	group_id = fn->group_id;

	if (!mlx5_lag_sd_all_paired(primary))
		goto unlock;

	if (!mlx5_lag_shared_fdb_supported_filter(ldev, group_id)) {
		sd_warn(primary, "Shared FDB not supported\n");
		goto unlock;
	}

	/* Initialize vport metadata for all group devices. This is deferred
	 * from esw_offloads_enable() because mlx5_sd_pf_num_get() requires
	 * the SD group to be ready.
	 */
	mlx5_sd_for_each_dev(i, primary, pos) {
		struct mlx5_eswitch *esw = pos->priv.eswitch;

		err = mlx5_esw_offloads_init_deferred_metadata(esw);
		if (err) {
			sd_warn(primary, "Failed to init metadata for %s: %d\n",
				dev_name(pos->device), err);
			goto unlock;
		}
	}

	err = mlx5_lag_shared_fdb_create(ldev, NULL, 0, group_id);
	if (err)
		sd_warn(primary, "Failed to create shared FDB: %d\n", err);
	else
		sd_info(primary, "Shared FDB created\n");

unlock:
	mutex_unlock(&ldev->lock);
unlock_devcom:
	mlx5_devcom_comp_unlock(sd_devcom);
}

static struct mlx5_core_dev *mlx5_lag_sd_next_group(struct mlx5_lag *ldev,
						    int *idx)
{
	struct mlx5_core_dev *dev = NULL;
	struct lag_fn *fn;
	int i;

	mutex_lock(&ldev->lock);
	mlx5_ldev_for_each(i, *idx, ldev) {
		fn = mlx5_lag_fn(ldev, i);
		if (fn->group_id) {
			dev = fn->dev;
			*idx = i + 1;
			break;
		}
	}
	mutex_unlock(&ldev->lock);
	return dev;
}

void mlx5_lag_sd_activate_work(struct work_struct *work)
{
	struct mlx5_lag *ldev = container_of(work, struct mlx5_lag,
					     sd_activate_work);
	struct mlx5_devcom_comp_dev *devcom;
	struct mlx5_core_dev *dev;
	int idx = 0;

	devcom = mlx5_lag_get_devcom_comp(ldev);
	if (!devcom)
		return;

	mlx5_devcom_comp_lock(devcom);
	if (__mlx5_lag_is_active(ldev))
		goto unlock;

	while ((dev = mlx5_lag_sd_next_group(ldev, &idx)))
		mlx5_lag_sd_activate_shared_fdb(ldev, dev);
unlock:
	mlx5_devcom_comp_unlock(devcom);
}

void mlx5_lag_sd_activate(struct mlx5_core_dev *primary)
{
	struct mlx5_lag *ldev = mlx5_lag_dev(primary);

	if (!ldev) {
		sd_warn(primary, "Shared FDB MUST have ldev\n");
		return;
	}

	queue_work(ldev->wq, &ldev->sd_activate_work);
}
