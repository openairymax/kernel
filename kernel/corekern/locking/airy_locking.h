/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Copyright (c) 2025-2026 SPHARX Ltd. All Rights Reserved.
 *
 * airy_locking.h — 核心内核锁子系统的内部接口。
 *
 * 只声明子系统拉起入口：api 聚合入口在 late_initcall 阶段先拉起
 * 锁原语，其余 corekern 子目录才可持有自旋锁。
 */

#ifndef _AIRY_LOCKING_H
#define _AIRY_LOCKING_H

int airy_locking_init(void);

#endif /* _AIRY_LOCKING_H */
