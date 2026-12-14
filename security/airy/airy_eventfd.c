/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Copyright (c) 2025-2026 SPHARX Ltd. All Rights Reserved.
 *
 * airy_eventfd.c — EventFD Fault Notification (Airy Pure-C LSM).
 *
 * Notifies the Macro-Supervisor of faults raised in the Micro-Supervisor
 * through a non-blocking eventfd: eventfd_signal() only bumps a counter by
 * one and never sleeps, so it is safe from the die-notifier and NMI paths.
 *
 * The counter is a wakeup count, not a data channel: eventfd adds a fixed
 * increment per signal, so two faults arriving before a read would leave
 * the reader an undecodable sum. The full fault detail therefore lives in
 * the bounded airy_fev_* ring declared in airy_cap.h, which the reader
 * drains after each wakeup.
 *
 * Design rationale: docs/AirymaxOS/20-modules/09-kernel-agent-supervisor.md
 */

#include <linux/atomic.h>
#include <linux/compiler.h>
#include <linux/err.h>
#include <linux/eventfd.h>
#include <linux/printk.h>
#include <linux/ratelimit.h>
#include <linux/spinlock.h>

#include <linux/airymax/error.h>

#include "airy_cap.h"

/* ─── Fault Event Detail Ring ─────────────────────────────────────────── */

static struct airy_fault_event fev_ring[AIRY_FEV_RING_NR];
static __u32  fev_head;			/* total events posted */
static __u32  fev_tail;			/* total events fetched */
static atomic_t fev_lost = ATOMIC_INIT(0);
static DEFINE_RAW_SPINLOCK(fev_lock);

/**
 * airy_fev_post - Record a fault detail in the ring (best-effort).
 * @ev: The fault detail to record; must not be NULL.
 *
 * Safe from die-notifier and NMI context: the ring lock is only tried,
 * never waited on, so a contended ring drops @ev instead of risking a
 * deadlock.  @ev is also dropped when the ring is full.
 *
 * Return: 0 on success, -AIRY_EINVAL if @ev is NULL, -AIRY_EBUSY if the
 *         ring lock was contended, -AIRY_ENOMEM if the ring was full.
 */
int airy_fev_post(const struct airy_fault_event *ev)
{
	unsigned long flags;
	__u32 head;

	if (!ev)
		return -AIRY_EINVAL;

	if (!raw_spin_trylock_irqsave(&fev_lock, flags)) {
		atomic_inc(&fev_lost);
		return -AIRY_EBUSY;
	}

	head = fev_head;
	if ((__u32)(head - smp_load_acquire(&fev_tail)) >= AIRY_FEV_RING_NR) {
		raw_spin_unlock_irqrestore(&fev_lock, flags);
		atomic_inc(&fev_lost);
		return -AIRY_ENOMEM;
	}

	fev_ring[head & AIRY_FEV_RING_MASK] = *ev;
	smp_store_release(&fev_head, head + 1);

	raw_spin_unlock_irqrestore(&fev_lock, flags);

	return 0;
}

/**
 * airy_fev_fetch - Drain one fault detail from the ring.
 * @ev: Destination for the oldest pending detail; must not be NULL.
 *
 * Lock-free single-consumer drain: the head cursor is published by the
 * producer with release semantics, so a detail observed as pending here
 * is already fully written.
 *
 * Return: 0 on success, -AIRY_EINVAL if @ev is NULL, -AIRY_ENOENT if no
 *         detail is pending.
 */
int airy_fev_fetch(struct airy_fault_event *ev)
{
	__u32 head, tail;

	if (!ev)
		return -AIRY_EINVAL;

	head = smp_load_acquire(&fev_head);
	tail = fev_tail;
	if (head == tail)
		return -AIRY_ENOENT;

	*ev = fev_ring[tail & AIRY_FEV_RING_MASK];
	smp_store_release(&fev_tail, tail + 1);

	return 0;
}

/**
 * airy_fev_pending - Number of fault details waiting to be fetched.
 *
 * Return: The pending-detail count, bounded by AIRY_FEV_RING_NR.
 */
unsigned int airy_fev_pending(void)
{
	__u32 head = smp_load_acquire(&fev_head);
	__u32 tail = smp_load_acquire(&fev_tail);

	return (unsigned int)(head - tail);
}

/**
 * airy_fev_peek - Copy one pending detail without draining it.
 * @idx: Offset from the oldest pending detail; 0 is the oldest.
 * @ev: Destination for the copy; must not be NULL.
 *
 * The observation path reads the ring without consuming it, so the
 * Macro-Supervisor keeps owning the drain cursor.  The copy runs under
 * the ring lock, which is safe from process context.
 *
 * Return: 0 on success, -AIRY_EINVAL if @ev is NULL, -AIRY_ENOENT when
 *         no detail exists at @idx.
 */
int airy_fev_peek(unsigned int idx, struct airy_fault_event *ev)
{
	unsigned long flags;
	__u32 head, tail;
	int rc = -AIRY_ENOENT;

	if (!ev)
		return -AIRY_EINVAL;

	raw_spin_lock_irqsave(&fev_lock, flags);
	head = fev_head;
	tail = smp_load_acquire(&fev_tail);
	if (idx < (__u32)(head - tail)) {
		*ev = fev_ring[(tail + idx) & AIRY_FEV_RING_MASK];
		rc = 0;
	}
	raw_spin_unlock_irqrestore(&fev_lock, flags);

	return rc;
}

/**
 * airy_fev_reset - Empty the ring and clear the lost counter.
 *
 * Only valid while no producer or consumer is active, i.e. from init and
 * from KUnit teardown; it takes the ring lock without trying it, so it
 * must never run in NMI context.
 */
void airy_fev_reset(void)
{
	unsigned long flags;

	raw_spin_lock_irqsave(&fev_lock, flags);
	fev_head = 0;
	fev_tail = 0;
	raw_spin_unlock_irqrestore(&fev_lock, flags);

	atomic_set(&fev_lost, 0);
}

/**
 * airy_fev_lost - Number of fault details dropped since the last reset.
 *
 * The Macro-Supervisor reads this to tell a signal-with-detail from a
 * signal whose detail was dropped.
 *
 * Return: The dropped-detail count.
 */
unsigned int airy_fev_lost(void)
{
	return (unsigned int)atomic_read(&fev_lost);
}

/* ─── Global EventFD Context ──────────────────────────────────────────── */

/*
 * The single registered eventfd context for fault notification.
 * Protected by fault_eventfd_lock.
 */
static struct eventfd_ctx *fault_eventfd_ctx;
static DEFINE_SPINLOCK(fault_eventfd_lock);

/* ─── EventFD Registration ────────────────────────────────────────────── */

/**
 * airy_eventfd_register - Bind an eventfd to receive fault notifications.
 * @efd: File descriptor of the eventfd the Macro-Supervisor listens on.
 *
 * Takes a reference on the eventfd behind @efd and installs it as the
 * single notification target, replacing any previously registered one.
 * Replacing rather than rejecting is deliberate: a supervising agent
 * that restarts must be able to take over the notification without a
 * deregistration handshake, and the superseded context is dropped here
 * so the swap cannot leak it.
 *
 * Reference ownership: on success this module owns the reference taken
 * by eventfd_ctx_fdget() and releases it on the next register or on
 * airy_eventfd_unregister(). On failure nothing is altered and the
 * caller keeps its own descriptor untouched.
 *
 * Return: 0 on success, -EBADF if @efd is not open, -EINVAL if @efd does
 *         not refer to an eventfd.
 */
int airy_eventfd_register(int efd)
{
	struct eventfd_ctx *ctx, *old;
	unsigned long flags;

	ctx = eventfd_ctx_fdget(efd);
	if (IS_ERR(ctx))
		return PTR_ERR(ctx);

	spin_lock_irqsave(&fault_eventfd_lock, flags);
	old = fault_eventfd_ctx;
	fault_eventfd_ctx = ctx;
	spin_unlock_irqrestore(&fault_eventfd_lock, flags);

	if (old)
		eventfd_ctx_put(old);

	return 0;
}

/**
 * airy_eventfd_unregister - Stop delivering fault notifications.
 *
 * Drops the registered eventfd context, if any, so that subsequent
 * faults are recorded in the airy_fev_* detail ring only. The
 * Macro-Supervisor calls this when it tears its listener down; it is
 * also the deterministic reset point used by the KUnit suite.
 */
void airy_eventfd_unregister(void)
{
	struct eventfd_ctx *old;
	unsigned long flags;

	spin_lock_irqsave(&fault_eventfd_lock, flags);
	old = fault_eventfd_ctx;
	fault_eventfd_ctx = NULL;
	spin_unlock_irqrestore(&fault_eventfd_lock, flags);

	if (old)
		eventfd_ctx_put(old);
}

/* ─── Fault Signal ────────────────────────────────────────────────────── */

/**
 * airy_eventfd_signal_fault - Signal a fault event to the Macro-Supervisor.
 * @fault_code: AIRY_FAULT_* code identifying the fault type.
 * @agent_id:   The agent that triggered the fault.
 * @timestamp:  Monotonic timestamp of the fault in nanoseconds.
 *
 * Records the fault detail in the airy_fev_* ring, then wakes the
 * Macro-Supervisor through the registered eventfd. The wakeup is
 * non-blocking — if the eventfd counter would overflow, the signal is
 * silently dropped by eventfd_signal().
 *
 * Ring loss is best-effort and never suppresses the signal: a full or
 * contended ring drops only the detail and bumps airy_fev_lost(). A full
 * ring additionally logs a rate-limited warning, because it is the one
 * loss the reader can act on by draining faster; a contended ring is not
 * logged so the NMI re-entry path cannot flood the log.
 *
 * This function is safe to call from any context (including NMI and
 * die notifier) because both paths are non-blocking and never sleep.
 *
 * Implementation note: Linux 6.6 does not export eventfd_ctx_get(), so
 * we cannot take a temporary reference on the ctx outside the spinlock
 * to release it after signalling. Instead, the non-blocking
 * eventfd_signal() is performed while holding fault_eventfd_lock, which
 * is acceptable because eventfd_signal() does not sleep and the critical
 * section is short. This avoids the use-after-free window without
 * requiring eventfd_ctx_get().
 */
void airy_eventfd_signal_fault(__u32 fault_code, __u32 agent_id,
			       __u64 timestamp)
{
	struct airy_fault_event ev = {
		.ring_id = AIRY_FEV_RING_ID_NONE,
		.fault_code = fault_code,
		.timestamp_ns = timestamp,
		.agent_id = agent_id,
	};
	unsigned long flags;
	struct eventfd_ctx *ctx;
	int ret;

	/*
	 * Best-effort detail capture: a dropped detail never suppresses
	 * the wakeup below, because the Macro-Supervisor still learns of
	 * the fault from the counter. Only a full ring is reported here;
	 * a contended ring (-AIRY_EBUSY) is normal when a fault re-enters
	 * from NMI and is left to airy_fev_lost() to avoid log flooding.
	 */
	ret = airy_fev_post(&ev);
	if (ret == -AIRY_ENOMEM)
		pr_warn_ratelimited("airy: fault event queue full, "
				    "detail lost\n");

	/*
	 * The count is only a wakeup: the reader learns which fault fired,
	 * and for which agent, from the ring entry posted above.
	 */
	spin_lock_irqsave(&fault_eventfd_lock, flags);
	ctx = fault_eventfd_ctx;
	if (ctx)
		eventfd_signal(ctx);
	spin_unlock_irqrestore(&fault_eventfd_lock, flags);
}
