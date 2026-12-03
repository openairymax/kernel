// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (c) 2025-2026 SPHARX Ltd. All Rights Reserved.
 *
 * airy_wx_table.c — W^X 例外表，由 ci/tools/wx-table-gen.py 生成。
 *
 * 不要手改本文件：唯一可编辑源是 distro/lockfile/wx-exceptions.toml，
 * CI 以 wx-table-gen.py --check 逐字节断言两者一致。
 *
 * 表只装 ALLOW 行：命中的请求由拒绝转为受理；未命中落回
 * default_verdict = DENY，因此空清单也是 fail-closed 的，而每一条例外
 * 都能在同一处被评审。
 *
 * SSoT: 110-security/10-policy-compiler.md §7;
 *       0.0.5 施工图纸 §14.11。
 */

#include <linux/kernel.h>

#include <linux/airymax/security_types.h>
#include <airymax/airy_policy.h>

static const char *const wx_flds[] = {
	"req_prot",
	"old_prot",
	"agent_id",
};

/* unbound-tasks: agent_id=0 */
static const struct airy_policy_cond wx_c0[] = {
	{ .field = 2, .op = AIRY_CMP_EQ, .value = 0x0 },
};

static const struct airy_policy_row wx_rows[] = {
	{ .conds = wx_c0, .cond_count = ARRAY_SIZE(wx_c0),
	  .verdict = AIRY_VERDICT_ALLOW, .fault = 0 },
};

const struct airy_policy_table airy_wx_table = {
	.name = "wx-exceptions",
	.hook = "file_mprotect",
	.rows = wx_rows,
	.row_count = ARRAY_SIZE(wx_rows),
	.field_count = ARRAY_SIZE(wx_flds),
	.field_names = wx_flds,
	.default_verdict = AIRY_VERDICT_DENY,
};
