// SPDX-License-Identifier: GPL-2.0 OR Linux-OpenIB
/* Copyright (c) 2026, NVIDIA CORPORATION & AFFILIATES. All rights reserved. */

#include <linux/netdevice.h>
#include <linux/mlx5/driver.h>
#include <linux/mlx5/eswitch.h>
#include "mlx5_core.h"
#include "lag.h"
#include "eswitch.h"

bool mlx5_lag_shared_fdb_supported_filter(struct mlx5_lag *ldev, u32 filter)
{
	int idx = mlx5_lag_get_dev_index_by_seq_filter(ldev, MLX5_LAG_P1,
						       filter);
	struct mlx5_core_dev *dev0, *dev;
	bool ret = false;
	int i;

	if (idx < 0)
		return false;

	dev0 = mlx5_lag_fn(ldev, idx)->dev;
	mlx5_lag_for_each(i, 0, ldev, filter) {
		if (i == idx)
			continue;
		dev = mlx5_lag_fn(ldev, i)->dev;
		if (is_mdev_switchdev_mode(dev) &&
		    mlx5_eswitch_vport_match_metadata_enabled(dev->priv.eswitch) &&
		    MLX5_CAP_GEN(dev, lag_native_fdb_selection) &&
		    MLX5_CAP_ESW(dev, root_ft_on_other_esw) &&
		    mlx5_eswitch_is_peer(dev0->priv.eswitch, dev->priv.eswitch))
			continue;
		return false;
	}

	if (is_mdev_switchdev_mode(dev0) &&
	    mlx5_eswitch_vport_match_metadata_enabled(dev0->priv.eswitch) &&
	    mlx5_esw_offloads_devcom_is_ready(dev0->priv.eswitch))
		ret = true;

	return ret;
}

static int mlx5_lag_create_single_fdb_filter(struct mlx5_lag *ldev, u32 filter)
{
	int master_idx = mlx5_lag_get_dev_index_by_seq_filter(ldev, MLX5_LAG_P1,
							     filter);
	struct mlx5_eswitch *master_esw;
	struct mlx5_core_dev *dev0;
	int i, j;
	int err;

	if (master_idx < 0)
		return -EINVAL;

	dev0 = mlx5_lag_fn(ldev, master_idx)->dev;
	master_esw = dev0->priv.eswitch;
	mlx5_lag_for_each(i, 0, ldev, filter) {
		struct mlx5_eswitch *slave_esw;

		if (i == master_idx)
			continue;

		slave_esw = mlx5_lag_fn(ldev, i)->dev->priv.eswitch;

		err = mlx5_eswitch_offloads_single_fdb_add_one(master_esw,
							       slave_esw,
							       ldev->max_fns);
		if (err)
			goto err;
	}
	return 0;
err:
	mlx5_lag_for_each_reverse(j, i - 1, 0, ldev, filter) {
		struct mlx5_eswitch *slave_esw;

		if (j == master_idx)
			continue;
		slave_esw = mlx5_lag_fn(ldev, j)->dev->priv.eswitch;
		mlx5_eswitch_offloads_single_fdb_del_one(master_esw, slave_esw);
	}
	return err;
}

int mlx5_lag_create_vport_lag(struct mlx5_lag *ldev, u32 group_id)
{
	u32 filter = group_id ? group_id : MLX5_LAG_FILTER_ALL;
	int master_idx = mlx5_lag_get_dev_index_by_seq_filter(ldev, MLX5_LAG_P1,
							     filter);
	struct mlx5_eswitch *master_esw;
	struct mlx5_core_dev *dev0;
	int i, j;
	int err;

	if (master_idx < 0)
		return -EINVAL;

	dev0 = mlx5_lag_fn(ldev, master_idx)->dev;
	master_esw = dev0->priv.eswitch;

	mlx5_lag_for_each(i, 0, ldev, filter) {
		struct mlx5_eswitch *slave_esw;

		if (i == master_idx)
			continue;

		slave_esw = mlx5_lag_fn(ldev, i)->dev->priv.eswitch;
		err = mlx5_eswitch_offloads_vport_lag_add_one(master_esw,
							      slave_esw);
		if (err)
			goto err;
	}

	return 0;

err:
	mlx5_lag_for_each_reverse(j, i - 1, 0, ldev, filter) {
		struct mlx5_eswitch *slave_esw;

		if (j == master_idx)
			continue;
		slave_esw = mlx5_lag_fn(ldev, j)->dev->priv.eswitch;
		mlx5_eswitch_offloads_vport_lag_del_one(master_esw, slave_esw,
							ldev->max_fns);
	}
	return err;
}

int mlx5_lag_destroy_vport_lag(struct mlx5_lag *ldev, u32 group_id)
{
	u32 filter = group_id ? group_id : MLX5_LAG_FILTER_ALL;
	int master_idx = mlx5_lag_get_dev_index_by_seq_filter(ldev, MLX5_LAG_P1,
							     filter);
	struct mlx5_eswitch *master_esw;
	struct mlx5_core_dev *dev0;
	int i;

	if (master_idx < 0)
		return 0;

	dev0 = mlx5_lag_fn(ldev, master_idx)->dev;
	master_esw = dev0->priv.eswitch;

	mlx5_lag_for_each(i, 0, ldev, filter) {
		struct mlx5_core_dev *dev;

		if (i == master_idx)
			continue;
		dev = mlx5_lag_fn(ldev, i)->dev;
		mlx5_eswitch_offloads_vport_lag_del_one(master_esw,
							dev->priv.eswitch,
							ldev->max_fns);
	}
	return 0;
}

static void mlx5_lag_destroy_single_fdb_filter(struct mlx5_lag *ldev,
					       u32 filter)
{
	int master_idx = mlx5_lag_get_dev_index_by_seq_filter(ldev, MLX5_LAG_P1,
							     filter);
	struct mlx5_eswitch *master_esw;
	struct mlx5_eswitch *peer_esw;
	int i;

	if (master_idx < 0)
		return;

	master_esw = mlx5_lag_fn(ldev, master_idx)->dev->priv.eswitch;
	mlx5_lag_for_each(i, 0, ldev, filter) {
		if (i == master_idx)
			continue;

		peer_esw = mlx5_lag_fn(ldev, i)->dev->priv.eswitch;
		mlx5_eswitch_offloads_single_fdb_del_one(master_esw, peer_esw);
	}
}

int mlx5_lag_create_single_fdb(struct mlx5_lag *ldev)
{
	return mlx5_lag_create_single_fdb_filter(ldev, MLX5_LAG_FILTER_ALL);
}

void mlx5_lag_destroy_single_fdb(struct mlx5_lag *ldev)
{
	mlx5_lag_destroy_single_fdb_filter(ldev, MLX5_LAG_FILTER_ALL);
}

static int mlx5_lag_shared_fdb_activate(struct mlx5_lag *ldev,
					struct lag_tracker *tracker,
					enum mlx5_lag_mode mode, u32 filter,
					struct mlx5_core_dev *master)
{
	struct lag_fn *fn;
	int err, i;

	if (filter == MLX5_LAG_FILTER_PORTS || filter == MLX5_LAG_FILTER_ALL)
		return mlx5_activate_lag(ldev, tracker, mode, true);

	err = mlx5_lag_create_single_fdb_filter(ldev, filter);
	if (err)
		return err;

	mlx5_lag_for_each(i, 0, ldev, filter) {
		fn = mlx5_lag_fn(ldev, i);
		fn->sd_fdb_active = true;
	}
	BLOCKING_INIT_NOTIFIER_HEAD(&master->priv.lag_nh);
	return 0;
}

static int mlx5_lag_shared_fdb_deactivate(struct mlx5_lag *ldev, u32 filter)
{
	struct lag_fn *fn;
	int i;

	if (filter == MLX5_LAG_FILTER_PORTS || filter == MLX5_LAG_FILTER_ALL)
		return mlx5_deactivate_lag(ldev);

	mlx5_lag_for_each(i, 0, ldev, filter) {
		fn = mlx5_lag_fn(ldev, i);
		fn->sd_fdb_active = false;
	}
	mlx5_lag_destroy_single_fdb_filter(ldev, filter);
	return 0;
}

static int mlx5_lag_shared_fdb_enable_ib(struct mlx5_lag *ldev,
					 struct mlx5_core_dev *master,
					 u32 filter)
{
	int err;

	mlx5_lag_rescan_dev_locked(ldev, master, true);
	err = mlx5_lag_reload_ib_reps_from_locked(ldev, 0, filter, false);
	if (err) {
		mlx5_core_err(master, "Failed to enable lag\n");
		mlx5_lag_rescan_dev_locked(ldev, master, false);
	}
	return err;
}

static void mlx5_self_controller_set(struct mlx5_lag *ldev, u32 filter)
{
	struct mlx5_core_dev *dev, *master_dev = NULL;
	struct mlx5_esw_functions *esw_funcs;
	struct mlx5_eswitch *esw;
	int i;

	mlx5_lag_for_each(i, 0, ldev, filter) {
		dev = mlx5_lag_fn(ldev, i)->dev;
		esw = dev->priv.eswitch;
		esw_funcs = &esw->esw_funcs;
		if (!mlx5_lag_is_master(dev))
			esw_funcs->phys_port_cnum = esw_funcs->controller_num;
		else
			master_dev = dev;
	}

	if (!master_dev)
		return;

	mlx5_lag_for_each(i, 0, ldev, filter) {
		struct mlx5_esw_functions *master_esw_funcs;
		u32 host_ctrl_num, master_host_ctrl_num;
		struct mlx5_eswitch *master_esw;

		dev = mlx5_lag_fn(ldev, i)->dev;
		esw = dev->priv.eswitch;
		esw_funcs = &esw->esw_funcs;
		host_ctrl_num = esw_funcs->controller_num;

		master_esw = master_dev->priv.eswitch;
		master_esw_funcs = &master_esw->esw_funcs;
		master_host_ctrl_num = master_esw_funcs->controller_num;
		if (host_ctrl_num == master_host_ctrl_num)
			esw_funcs->phys_port_cnum = 0;
	}
}

/**
 * mlx5_lag_shared_fdb_create - Create shared FDB LAG
 * @ldev: LAG device
 * @tracker: LAG tracker (NULL for SD)
 * @mode: LAG mode (unused for SD)
 * @group_id: SD group ID; 0 (MLX5_LAG_FILTER_PORTS) for ports LAG;
 *            MLX5_LAG_FILTER_ALL for all-device (mpesw) LAG
 *
 * When group_id is 0 (MLX5_LAG_FILTER_PORTS) or MLX5_LAG_FILTER_ALL,
 * activates a FW LAG with shared FDB.
 * When group_id is a specific SD group ID, creates a software-only shared
 * FDB scoped to that group (no FW LAG commands).
 *
 * Return: 0 on success, negative error code on failure.
 */
int mlx5_lag_shared_fdb_create(struct mlx5_lag *ldev,
			       struct lag_tracker *tracker,
			       enum mlx5_lag_mode mode,
			       u32 group_id)
{
	u32 filter = group_id ? group_id : MLX5_LAG_FILTER_ALL;
	int idx = mlx5_lag_get_dev_index_by_seq_filter(ldev, MLX5_LAG_P1,
						       filter);
	struct mlx5_core_dev *dev0;
	int err;

	if (idx < 0)
		return -EINVAL;

	dev0 = mlx5_lag_fn(ldev, idx)->dev;

	mlx5_lag_remove_devices_filter(ldev, filter);

	err = mlx5_lag_shared_fdb_activate(ldev, tracker, mode, filter, dev0);
	if (err) {
		if (filter == MLX5_LAG_FILTER_PORTS ||
		    filter == MLX5_LAG_FILTER_ALL)
			mlx5_core_warn(dev0,
				       "Failed to create LAG in shared FDB mode (%d)\n",
				       err);
		else
			mlx5_core_warn(dev0,
				       "Failed to create SD shared FDB (%d)\n",
				       err);
		goto err_add_devices;
	}

	err = mlx5_lag_shared_fdb_enable_ib(ldev, dev0, filter);
	if (err)
		goto err_deactivate;

	if (filter == MLX5_LAG_FILTER_PORTS || filter == MLX5_LAG_FILTER_ALL)
		mlx5_lag_set_vports_agg_speed(ldev);

	mlx5_self_controller_set(ldev, filter);

	return 0;

err_deactivate:
	mlx5_lag_shared_fdb_deactivate(ldev, filter);
	if (filter != MLX5_LAG_FILTER_PORTS && filter != MLX5_LAG_FILTER_ALL)
		mlx5_lag_unload_reps_from_locked(ldev, filter);
err_add_devices:
	mlx5_lag_add_devices_filter(ldev, filter);
	mlx5_lag_reload_ib_reps_from_locked(ldev, 0, filter, true);
	return err;
}

static void mlx5_self_controller_reset(struct mlx5_lag *ldev, u32 filter)
{
	struct mlx5_esw_functions *esw_funcs;
	struct mlx5_core_dev *dev;
	struct mlx5_eswitch *esw;
	int i;

	mlx5_lag_for_each(i, 0, ldev, filter) {
		dev = mlx5_lag_fn(ldev, i)->dev;
		esw = dev->priv.eswitch;
		esw_funcs = &esw->esw_funcs;
		esw_funcs->phys_port_cnum = 0;
	}
}

void mlx5_lag_shared_fdb_destroy(struct mlx5_lag *ldev, u32 group_id)
{
	u32 filter = group_id ? group_id : MLX5_LAG_FILTER_ALL;
	int err;

	mlx5_self_controller_reset(ldev, filter);

	mlx5_lag_remove_devices_filter(ldev, filter);

	err = mlx5_lag_shared_fdb_deactivate(ldev, filter);
	if (err)
		return;
	if (filter != MLX5_LAG_FILTER_PORTS && filter != MLX5_LAG_FILTER_ALL)
		mlx5_lag_unload_reps_from_locked(ldev, filter);

	mlx5_lag_add_devices_filter(ldev, filter);
	mlx5_lag_reload_ib_reps_from_locked(ldev,
					    MLX5_PRIV_FLAGS_DISABLE_ALL_ADEV,
					    filter, true);
}

/* Like mlx5_lag_shared_fdb_destroy() for a bond of ports without an SD
 * group: a failed reload doesn't take the RDMA device away again.
 */
static void mlx5_lag_sd_bond_restore_port(struct mlx5_lag *ldev,
					  struct mlx5_core_dev *dev)
{
	mlx5_lag_rescan_dev_locked(ldev, dev, true);
	mlx5_lag_reload_ib_reps_from_locked(ldev,
					    MLX5_PRIV_FLAGS_DISABLE_ALL_ADEV,
					    MLX5_LAG_FILTER_PORTS, true);
}

/* Restore the group roots before re-registering their RDMA devices. Ethernet
 * representors and the flow tables they own stay alive throughout the change.
 * A port which isn't part of an SD group only gets its RDMA device back.
 */
static void mlx5_lag_sd_bond_restore(struct mlx5_lag *ldev)
{
	struct lag_fn *fn;
	int err, i;

	mlx5_ldev_for_each(i, 0, ldev) {
		fn = mlx5_lag_fn(ldev, i);
		if (!fn->group_id) {
			mlx5_lag_sd_bond_restore_port(ldev, fn->dev);
			continue;
		}

		if (!mlx5_lag_shared_fdb_supported_filter(ldev, fn->group_id))
			continue;

		err = mlx5_lag_shared_fdb_activate(ldev, NULL,
						   MLX5_LAG_MODE_NONE,
						   fn->group_id, fn->dev);
		if (err)
			goto err_group;

		err = mlx5_lag_shared_fdb_enable_ib(ldev, fn->dev,
						    fn->group_id);
		if (!err)
			continue;

		mlx5_lag_shared_fdb_deactivate(ldev, fn->group_id);
err_group:
		/* As after a failed mlx5_lag_shared_fdb_create(): the VF and
		 * SF representors need the shared FDB, and each function gets
		 * an RDMA device of its own.
		 */
		mlx5_lag_unload_reps_from_locked(ldev, fn->group_id);
		mlx5_lag_add_devices_filter(ldev, fn->group_id);
		mlx5_lag_reload_ib_reps_from_locked(ldev, 0, fn->group_id,
						    true);
		mlx5_core_warn(fn->dev,
			       "Failed to restore port after SD bond (%d)\n",
			       err);
	}
}

/* The Ethernet representors stay loaded while the FDB root moves, and the
 * rules which were offloaded through them stay in the FDB of their own
 * eswitch. The FDB of the bond master is the root before and after, the
 * rules of the other functions may no longer be hit.
 *
 * A NIC without SD leaves the rules the same way when its uplinks are bonded
 * with a shared FDB and when it enters MPESW, without the warning.
 */
static void mlx5_lag_sd_bond_warn_flows(struct mlx5_lag *ldev,
					const char *change)
{
	int master_idx = mlx5_lag_get_dev_index_by_seq(ldev, MLX5_LAG_P1);
	struct mlx5_core_dev *dev;
	int i;

	mlx5_lag_for_each(i, 0, ldev, MLX5_LAG_FILTER_ALL) {
		if (i == master_idx)
			continue;

		dev = mlx5_lag_fn(ldev, i)->dev;
		if (!atomic64_read(&dev->priv.eswitch->offloads.num_flows))
			continue;

		mlx5_core_warn(dev,
			       "TC rules offloaded before the SD bond was %s may no longer be hit, add them again\n",
			       change);
	}
}

int mlx5_lag_sd_bond_create(struct mlx5_lag *ldev, struct lag_tracker *tracker)
{
	int idx = mlx5_lag_get_dev_index_by_seq(ldev, MLX5_LAG_P1);
	struct mlx5_core_dev *master;
	struct lag_fn *fn;
	int err, i;

	if (idx < 0)
		return -EINVAL;
	master = mlx5_lag_fn(ldev, idx)->dev;

	/* RDMA teardown must still see the old group masters and notifier
	 * heads, including when the combined FDB uses a different master.
	 */
	mlx5_lag_remove_devices_filter(ldev, MLX5_LAG_FILTER_ALL);
	mlx5_ldev_for_each(i, 0, ldev) {
		fn = mlx5_lag_fn(ldev, i);
		if (fn->sd_fdb_active)
			mlx5_lag_shared_fdb_deactivate(ldev, fn->group_id);
	}

	/* No LAG is left in firmware after a failure here, with one
	 * exception: mlx5_create_lag() only logs when it can't destroy the
	 * LAG after a failed single FDB setup. The error doesn't tell that
	 * apart, so the group FDBs are restored then as well, as the devices
	 * are added back after a failed mlx5_lag_shared_fdb_create().
	 */
	err = mlx5_lag_shared_fdb_activate(ldev, tracker, MLX5_LAG_MODE_SRIOV,
					   MLX5_LAG_FILTER_ALL, master);
	if (err)
		goto restore;

	err = mlx5_lag_shared_fdb_enable_ib(ldev, master, MLX5_LAG_FILTER_ALL);
	if (err) {
		/* Firmware still has the LAG if this fails. Don't restore
		 * the group FDBs then, see mlx5_lag_sd_bond_destroy().
		 */
		if (mlx5_lag_shared_fdb_deactivate(ldev, MLX5_LAG_FILTER_ALL))
			return err;
		goto restore;
	}

	mlx5_lag_set_vports_agg_speed(ldev);
	mlx5_lag_sd_bond_warn_flows(ldev, "created");
	return 0;

restore:
	mlx5_lag_sd_bond_restore(ldev);
	return err;
}

void mlx5_lag_sd_bond_destroy(struct mlx5_lag *ldev)
{
	mlx5_lag_reset_vports_speed(ldev);
	mlx5_lag_remove_devices_filter(ldev, MLX5_LAG_FILTER_ALL);
	/* Firmware still has the LAG if this fails. Stop here, like
	 * mlx5_lag_shared_fdb_destroy().
	 */
	if (mlx5_lag_shared_fdb_deactivate(ldev, MLX5_LAG_FILTER_ALL))
		return;

	mlx5_lag_sd_bond_restore(ldev);
	mlx5_lag_sd_bond_warn_flows(ldev, "removed");
}
