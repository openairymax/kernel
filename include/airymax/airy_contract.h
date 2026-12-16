/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Copyright (c) 2025-2026 SPHARX Ltd. All Rights Reserved.
 *
 * 文件头（中文）：AirymaxOS 内核侧 [SC] 契约编译期绑定头（A-11）。
 *
 * [SC] 共享契约头（kernel/include/uapi/linux/airymax/，与 agentrt 逐字节
 * 共享、受 sc-dual-ci 校验）各自只钉死本文件自身的布局。本头把契约与
 * 内核侧消费点之间的**跨边界不变量**在编译期钉死：契约一旦漂移，或内核
 * 侧消费结构（io_uring SQE128 命令载荷、能力表、纯 C LSM 钩子表）不再与
 * 契约吻合，编译立即失败。
 *
 * 本头属内核内部头（不在 include/uapi 下，不参与 agentrt 逐字节共享），
 * 因此可以引用内核专用类型（struct io_uring_cmd）与内核构建宏。
 *
 * 断言一律用 static_assert()（C11 _Static_assert 的文件作用域形态）；
 * BUILD_BUG_ON() 展开为语句，不能出现在全局作用域。
 */

#ifndef _AIRY_CONTRACT_H
#define _AIRY_CONTRACT_H

#include <linux/types.h>
#include <linux/init.h>
#include <linux/build_bug.h>
#include <linux/io_uring.h>

#include <linux/airymax/ipc.h>
#include <linux/airymax/syscalls.h>
#include <linux/airymax/security_types.h>
#include <linux/airymax/lsm_types.h>
#include <linux/airymax/cognition_types.h>
#include <linux/airymax/log_types.h>
#include <linux/airymax/sched.h>
#include <linux/airymax/memory_types.h>

/* 契约 ABI 版本快照：Layout C v4（对齐 ipc.h 文件头注释与 07-ipc-fastpath.md §5.7）。 */
#define AIRY_CONTRACT_ABI_VERSION	4

/* ─── io_uring SQE128 命令载荷 ──────────────────────────────────────────
 * 标准 SQE 的 cmd 字段仅 16 字节，放不下 IPC 命令；agent-linux 启用
 * IORING_SETUP_SQE128 后 cmd 扩展至 80 字节（07-ipc-fastpath.md §5.7）。
 * 命令区唯一来源是 SQE 本身，内核经 io_uring_sqe_cmd(ioucmd->sqe) 读取；
 * struct io_uring_cmd::pdu 是内核私有暂存，OLK 6.6 不会把用户 cmd 拷贝
 * 进去，因此任何消费点都不得从 pdu 取用户命令字节。
 */
#define AIRY_IPC_CMD_MAX	80

struct airy_ipc_cmd {
	struct airy_ipc_msg_hdr	*hdr;
	const void		*payload;
	size_t			payload_len;
	__u64			dst_task;
	__u32			ring_id;
	__u32			reserved;
};

static_assert(sizeof(struct airy_ipc_cmd) <= AIRY_IPC_CMD_MAX,
	      "airy_ipc_cmd must fit the 80-byte SQE128 cmd payload");

/* fastpath 只从 SQE cmd 前 32 字节取前 4 个字段，故 ring_id 之前必须落在 32B 内。 */
static_assert(offsetof(struct airy_ipc_cmd, ring_id) <= 32,
	      "fastpath fields (hdr/payload/payload_len/dst_task) must fit cmd[32]");
static_assert(sizeof(((struct io_uring_cmd *)0)->pdu) == 32,
	      "struct io_uring_cmd pdu must stay 32 bytes");

/* ─── Layout C v4 消息头：契约字段在内核消费点复钉 ──────────────────────
 * ipc.h 已自钉一次；此处再钉一次，防止 [SC] 头内的断言在某些构建形态下
 * 被关闭后，内核侧消费点悄悄跑在漂移的布局上。
 */
static_assert(sizeof(struct airy_ipc_msg_hdr) == AIRY_IPC_HDR_SIZE,
	      "Layout C v4 header must stay 128 bytes");
static_assert(offsetof(struct airy_ipc_msg_hdr, opcode) == 4,
	      "Layout C v4 opcode offset must stay 4");
static_assert(offsetof(struct airy_ipc_msg_hdr, capability_badge) == 40,
	      "Layout C v4 capability_badge offset must stay 40");
static_assert(offsetof(struct airy_ipc_msg_hdr, payload_len) == 48,
	      "Layout C v4 payload_len offset must stay 48");
static_assert(offsetof(struct airy_ipc_msg_hdr, crc32) == 52,
	      "Layout C v4 crc32 offset must stay 52");
static_assert(offsetof(struct airy_ipc_msg_hdr, reserved) == 56,
	      "Layout C v4 reserved offset must stay 56");

/* ─── Badge 64 位分区：Epoch<<48 | RandomTag<<16 | Perms ────────────────
 * 三段掩码必须无缝铺满 64 位且互不重叠；任一移位量或掩码宽度漂移，
 * fastpath 的 C-S9 校验都会把伪造 badge 当成合法 badge。
 */
static_assert(AIRY_BADGE_EPOCH_SHIFT == 48, "badge epoch shift must stay 48");
static_assert(AIRY_BADGE_RANDTAG_SHIFT == 16, "badge randtag shift must stay 16");
static_assert(AIRY_BADGE_PERMS_SHIFT == 0, "badge perms shift must stay 0");
static_assert((AIRY_BADGE_EPOCH_MASK | AIRY_BADGE_RANDTAG_MASK |
	       AIRY_BADGE_PERMS_MASK) == ~(__u64)0,
	      "badge field masks must tile all 64 bits");
static_assert((AIRY_BADGE_EPOCH_MASK & AIRY_BADGE_RANDTAG_MASK) == 0,
	      "badge epoch/randtag masks must not overlap");
static_assert((AIRY_BADGE_EPOCH_MASK & AIRY_BADGE_PERMS_MASK) == 0,
	      "badge epoch/perms masks must not overlap");
static_assert((AIRY_BADGE_RANDTAG_MASK & AIRY_BADGE_PERMS_MASK) == 0,
	      "badge randtag/perms masks must not overlap");

/* ─── 能力 ID 与权限位 ────────────────────────────────────────────────
 * 41 个 POSIX ID + 3 个 Airymax 扩展 = 44；权限位与保留位在 16 位内互补。
 */
static_assert(AIRY_CAP_ID_MAX == 44, "capability ID space must stay 44 entries");
static_assert(AIRY_CAP_AGENT_SPAWN == 41, "AIRY_CAP_AGENT_SPAWN must stay 41");
static_assert(AIRY_CAP_GPU_SCHED == 42, "AIRY_CAP_GPU_SCHED must stay 42");
static_assert(AIRY_CAP_NPU_ACCESS == 43, "AIRY_CAP_NPU_ACCESS must stay 43");
static_assert((AIRY_CAP_PERM_ALL | AIRY_CAP_PERM_RESERVED) == 0xFFFF,
	      "capability perms and reserved bits must tile 16 bits");
static_assert((AIRY_CAP_PERM_ALL & AIRY_CAP_PERM_RESERVED) == 0,
	      "capability perms must not overlap reserved bits");

/* ─── 能力槽与任务安全上下文：内核侧按固定布局读写 ────────────────────
 * airy_cap_slot 的 80B（AIRY_ALIGNED(64)）布局、airy_task_sec 的 LSM blob
 * 尺寸，都是内核侧按偏移直接访问的结构；契约漂移会静默破坏内存。
 */
static_assert(offsetof(struct airy_cap_slot, _reserved) == 40,
	      "airy_cap_slot MDB block must start at offset 40");
static_assert(offsetof(struct airy_cap_slot, _reserved) +
	      sizeof(((struct airy_cap_slot *)0)->_reserved) == 80,
	      "airy_cap_slot field extent must stay 80 bytes");
static_assert(_Alignof(struct airy_cap_slot) == 64,
	      "airy_cap_slot must stay cacheline-aligned (AIRY_ALIGNED(64))");
static_assert(offsetof(struct airy_cap_slot, agent_id) == 8,
	      "airy_cap_slot agent_id offset must stay 8");
static_assert(offsetof(struct airy_cap_slot, randtag) == 16,
	      "airy_cap_slot randtag offset must stay 16");
static_assert(sizeof(struct airy_task_sec) == 48, "airy_task_sec must stay 48 bytes");
static_assert(offsetof(struct airy_task_sec, ipc_ring) == 40,
	      "airy_task_sec ipc_ring offset must stay 40");

/* ─── LSM blob 尺寸与 inode 安全上下文 ────────────────────────────────
 * airy_lsm.c 以 sizeof 设定 lsm_blob_sizes（.lbs_task/.lbs_inode），并按
 * airy_blob_sizes.lbs_* 手工定位每次 task/inode 的 security blob；blob
 * 尺寸或 inode 布局漂移会让钩子在错误偏移上读写，静默破坏内存。
 * AIRY_CAP_MAX_AGENTS 是 agent_caps[] 能力表的编译期数组上界，改动它即
 * 改变内核静态数据的尺寸。
 */
static_assert(sizeof(struct airy_inode_sec) == 8,
	      "airy_inode_sec blob must stay 8 bytes");
static_assert(offsetof(struct airy_inode_sec, cap_required) == 0,
	      "airy_inode_sec cap_required offset must stay 0");
static_assert(offsetof(struct airy_inode_sec, owner_agent) == 4,
	      "airy_inode_sec owner_agent offset must stay 4");
static_assert(AIRY_CAP_MAX_AGENTS == 1024,
	      "agent capability table must stay 1024 slots");

/* ─── A-ULP 日志记录：环形缓冲按固定槽步长读写 ───────
 * airy_log_ring.c 以 AIRY_LOG_RECORD_SIZE 为槽步长，
 * airy_log_reserve() 把记录指针交给生产者按偏移写入。
 * 尺寸、payload 容量或对齐漂移会让环形缓冲跨记录覆写；
 * level 空间漂移则会让越界值被当成合法枚举写入。
 */
static_assert(sizeof(struct airy_log_record) == AIRY_LOG_RECORD_SIZE,
	      "airy_log_record must stay 128 bytes");
static_assert(offsetof(struct airy_log_record, magic) == 0,
	      "airy_log_record magic offset must stay 0");
static_assert(offsetof(struct airy_log_record, level) == 4,
	      "airy_log_record level offset must stay 4");
static_assert(offsetof(struct airy_log_record, facility) == 6,
	      "airy_log_record facility offset must stay 6");
static_assert(offsetof(struct airy_log_record, timestamp_ns) == 8,
	      "airy_log_record timestamp_ns offset must stay 8");
static_assert(offsetof(struct airy_log_record, caller_id) == 16,
	      "airy_log_record caller_id offset must stay 16");
static_assert(offsetof(struct airy_log_record, payload_len) == 20,
	      "airy_log_record payload_len offset must stay 20");
static_assert(offsetof(struct airy_log_record, payload) == 24,
	      "airy_log_record payload offset must stay 24");
static_assert(sizeof(((struct airy_log_record *)0)->payload) == 96,
	      "airy_log_record payload must stay 96 bytes");
static_assert(offsetof(struct airy_log_record, reserved) == 120,
	      "airy_log_record reserved offset must stay 120");
static_assert(_Alignof(struct airy_log_record) == 64,
	      "airy_log_record must stay cacheline-aligned");
static_assert(AIRY_LOG_MAGIC == 0x414C4F47,
	      "log record magic must stay 'ALOG'");
static_assert(AIRY_LOG_DEBUG == 0, "log level DEBUG must stay 0");
static_assert(AIRY_LOG_FATAL == 4, "log level FATAL must stay 4");
static_assert(AIRY_LOG_LEVEL_MAX == 5, "log level space must stay 5 entries");

/* ─── 任务描述符：生命周期与调度共用布局 ────────
 * taskflow 按偏移直接读写 desc 的 magic/prio/vtime/state；
 * syscall 550 的 sched_tac 后端（M3）与用户态 SDK 共享该契约。
 * 字段偏移漂移会让双方对同一块内存解释出不同的 agent 身份。
 */
static_assert(sizeof(struct airy_task_desc) == 64,
	      "airy_task_desc must stay 64 bytes");
static_assert(offsetof(struct airy_task_desc, magic) == 0,
	      "airy_task_desc magic offset must stay 0");
static_assert(offsetof(struct airy_task_desc, prio) == 4,
	      "airy_task_desc prio offset must stay 4");
static_assert(offsetof(struct airy_task_desc, runtime_ns) == 8,
	      "airy_task_desc runtime_ns offset must stay 8");
static_assert(offsetof(struct airy_task_desc, deadline_ns) == 16,
	      "airy_task_desc deadline_ns offset must stay 16");
static_assert(offsetof(struct airy_task_desc, period_ns) == 24,
	      "airy_task_desc period_ns offset must stay 24");
static_assert(offsetof(struct airy_task_desc, vtime) == 32,
	      "airy_task_desc vtime offset must stay 32");
static_assert(offsetof(struct airy_task_desc, agent_id) == 36,
	      "airy_task_desc agent_id offset must stay 36");
static_assert(offsetof(struct airy_task_desc, sched_policy) == 40,
	      "airy_task_desc sched_policy offset must stay 40");
static_assert(offsetof(struct airy_task_desc, weight) == 44,
	      "airy_task_desc weight offset must stay 44");
static_assert(offsetof(struct airy_task_desc, state) == 48,
	      "airy_task_desc state offset must stay 48");
static_assert(offsetof(struct airy_task_desc, _reserved) == 52,
	      "airy_task_desc reserved offset must stay 52");
static_assert(_Alignof(struct airy_task_desc) == 64,
	      "airy_task_desc must stay cacheline-aligned");
static_assert(AIRY_TASK_MAGIC == 0x41475453u,
	      "task descriptor magic must stay 'AGTS'");

/* ─── 调度参数域：优先级、权重、vtime ──────
 * 优先级上界 139 是 Linux 原生 [0,139] 区间的终点；权重上限
 * 10000 是 EEVDF load_weight 的标度；vtime 以 Q16.16 定点表示，
 * 三者的取值域一旦漂移，调度换算会静默越界。
 */
static_assert(AIRY_PRIO_MIN == 0, "priority floor must stay 0");
static_assert(AIRY_PRIO_MAX == 139, "priority ceiling must stay 139");
static_assert(AIRY_WEIGHT_MIN == 1, "EEVDF weight floor must stay 1");
static_assert(AIRY_WEIGHT_MAX == 10000, "EEVDF weight ceiling must stay 10000");
static_assert(AIRY_VTIME_ONE == 65536, "vtime must stay Q16.16 fixed-point");

/* ─── agent 状态空间与 sched 操作码 ───────────
 * 8 态是生命周期状态机的完整定义域：状态名表、状态迁移表与
 * trace 事件都按该上界索引。操作码 0x01..0x07 是 syscall 550
 * 的合法域，0 与 >=MAX 一律在分发前拒绝。
 */
static_assert(AIRY_AGENT_INACTIVE == 0, "agent state INACTIVE must stay 0");
static_assert(AIRY_AGENT_DEAD == 7, "agent state DEAD must stay 7");
static_assert(AIRY_AGENT_STATE_MAX == 8, "agent state space must stay 8 entries");
static_assert(AIRY_SCHED_SET_POLICY == 0x01,
	      "sched op SET_POLICY must stay 0x01");
static_assert(AIRY_SCHED_YIELD == 0x07, "sched op YIELD must stay 0x07");
static_assert(AIRY_SCHED_OP_MAX == 0x08, "sched op space must stay 0x08");
static_assert(AIRY_SCHED_POLICY_DEADLINE == 1,
	      "sched policy space must start at 1");
static_assert(AIRY_SCHED_POLICY_BESTEFFORT == 4,
	      "sched policy space must end at 4");

/* ─── 内存分层、GFP 掩码与 rovol 操作码 ──────────
 * GFP 提示只取低 4 位判定层级；四个 GFP 标志必须恰好铺满该半字节
 * 并与 L1-L4 一一对应。页面分类共用同一半字节，铺满后新增类别才
 * 不会与既有类别碰撞。rovol 操作码 0x01..0x0A 是 syscall 549 的
 * 合法域，0 与 >=MAX 在分发前拒绝。
 */
static_assert(AIRY_MEM_HOT == 0, "memory tier HOT must stay L1");
static_assert(AIRY_MEM_WARM == 1, "memory tier WARM must stay L2");
static_assert(AIRY_MEM_COLD == 2, "memory tier COLD must stay L3");
static_assert(AIRY_MEM_PMEM == 3, "memory tier PMEM must stay L4");
static_assert(AIRY_MEM_LEVEL_MAX == 4, "memory tier space must stay 4 levels");
static_assert(AIRY_GFP_HOT == 0x01, "GFP hot flag must stay bit 0");
static_assert(AIRY_GFP_WARM == 0x02, "GFP warm flag must stay bit 1");
static_assert(AIRY_GFP_COLD == 0x04, "GFP cold flag must stay bit 2");
static_assert(AIRY_GFP_PMEM == 0x08, "GFP pmem flag must stay bit 3");
static_assert((AIRY_GFP_HOT | AIRY_GFP_WARM | AIRY_GFP_COLD |
	       AIRY_GFP_PMEM) == 0x0f,
	      "GFP tier flags must tile the low nibble");
static_assert(AIRY_PAGE_CLASS_ANON == 0x01, "page class ANON must stay bit 0");
static_assert(AIRY_PAGE_CLASS_FILE == 0x02, "page class FILE must stay bit 1");
static_assert(AIRY_PAGE_CLASS_SHMEM == 0x04, "page class SHMEM must stay bit 2");
static_assert(AIRY_PAGE_CLASS_AGENT == 0x08, "page class AGENT must stay bit 3");
static_assert((AIRY_PAGE_CLASS_ANON | AIRY_PAGE_CLASS_FILE |
	       AIRY_PAGE_CLASS_SHMEM | AIRY_PAGE_CLASS_AGENT) == 0x0f,
	      "page classes must tile the low nibble");
static_assert(AIRY_ROVOL_SNAPSHOT == 0x01, "rovol op SNAPSHOT must stay 0x01");
static_assert(AIRY_ROVOL_TIER_GET == 0x0A, "rovol op TIER_GET must stay 0x0A");
static_assert(AIRY_ROVOL_OP_MAX == 0x0B, "rovol op space must stay 0x0B");

/* ─── syscall 号段（548-551 核心 + 552-571 预留） ──────────────────────
 * 号段是 ABI；arch 接线（A-30..A-36）与用户态 SDK 都以此为唯一权威。
 */
static_assert(AIRY_SYS_CALL == 548, "AIRY_SYS_CALL must stay 548");
static_assert(AIRY_SYS_ROVOL_CTL == 549, "AIRY_SYS_ROVOL_CTL must stay 549");
static_assert(AIRY_SYS_SCHED_CTL == 550, "AIRY_SYS_SCHED_CTL must stay 550");
static_assert(AIRY_SYS_CLT_NOTIFY == 551, "AIRY_SYS_CLT_NOTIFY must stay 551");
static_assert(AIRY_SYS_RESERVED_BASE == 552, "reserved syscall base must stay 552");
static_assert(AIRY_SYS_RESERVED_END == 571, "reserved syscall end must stay 571");
static_assert(AIRY_SYS_SLOTS_MAX == 24, "Airymax syscall slot count must stay 24");

/* ─── 认知阶段号段：syscall 551 phase 取值边界 ──────────────────────────
 * 551 的 phase 是统一操作码：0/1/2 为 CoreLoopThree 三阶段，AIRY_COG_PHASE_MAX
 * 起为保留给模块 F 的 kthread 类 op（本版本外）。核内 airy_clt_kind() 与
 * 551 入口的边界判定都以此为准；阶段常量漂移会让「拒绝保留区」与「接受
 * 第一阶段」的边界静默分叉。
 */
static_assert(AIRY_COG_PERCEPT == 0, "cognition phase PERCEPT must stay 0");
static_assert(AIRY_COG_THINK == 1, "cognition phase THINK must stay 1");
static_assert(AIRY_COG_ACT == 2, "cognition phase ACT must stay 2");
static_assert(AIRY_COG_PHASE_MAX == 3, "cognition phase count must stay 3");

/* ─── 纯 C LSM 钩子数 ────────────────────────────────────────────────
 * 契约声明注册 7 个钩子；其与 airy_hooks[] 实际条数的一致性在 airy_lsm.c
 * 内以 ARRAY_SIZE 断言（钩子表为 static，见该文件）。
 */
static_assert(AIRY_LSM_HOOK_IMPLEMENTED == 7, "Airy LSM must register 7 hooks");

/* ─── 启动期契约快照自检 ────────────────────────────────────────────────
 * 编译期断言覆盖不到的运行时形态（目标架构实际布局）由 airy_contract_check()
 * 在启动期实测复核；Airy LSM 在注册钩子前必须先通过该自检，失败即保持
 * 不启用（fail-closed）。实现见 security/airy/airy_contract_check.c。
 */
int airy_contract_check(void);

#endif /* _AIRY_CONTRACT_H */
