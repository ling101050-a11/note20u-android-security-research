# Note20U temporary-root status (2026-12-19, latest)

Goal not yet achieved: no uid-0 helper proof / port 31337 response yet.

## Verified

- Correct KASLR leak is tracefs `leak_kaslr_slide()` (2MB perf leak is insufficient).
- Safe scratch locks: `LINK_LOCK_START=0xffffff800b37e900` (.bss `dump_skip.zeroes`).
- `Prim` slot0 read primitive works reliably (consumer returns, errno=110).
- Direct cred write is blocked by KDP (`CONFIG_KDP_CRED/NS/DMAP=y`): CPU hangs, uid stays 2000.
- `umh_helper.c` runs as shell; shell server is TCP 127.0.0.1:31337.
- First bound-WQ experiment (before PARK): kworker/0:2 really entered `process_one_work`
  on our forged work structure (x22=W, x19=fake pwq). Thus the rtmutex arbitrary pointer write
  can make workqueue execute a forged work item.

## Key new findings

- `struct worker_pool` layout is correct: worklist head is `pool+0x28`
  (confirmed by `__queue_work+...` disassembly: `ldr x10,[x9,#0x28]!`).
- Bound path: `system_wq` -> `wq->cpu_pwqs(+0x108)` -> `__per_cpu_offset[0]`
  -> `pwq=cpu_pwqs+pcpu0` -> `pool=pwq->pool` works.
- After a write primitive, W returning to `cv.wait` overwrites most of the 512B fpsimd
  stack payload. PARK_WAITER keeps W in userland but a readback proved only the first
  ~128 bytes of the vregs block remain: `W_old+0x20` (waiter+0x70) onwards are zero.
- Added contiguous raw painting: `RAW_PAINT` + `PAINT[64]`, `Prim::paint_custom()`
  (no consumer). Handler copies PAINT at vregs base v = waiter - 16. This makes the
  first 128 bytes fully controllable and independent of fake-waiter fields.
- The final payload at V=waiter-16 is a complete fake `subprocess_info`/work_struct:
  q0 real `pwq|0xf5`; q1/q2 entry next/prev=head; q3 func=umh_exec_work;
  q4 complete=0; q5 path=V+0x68; q6 argv=V+0x58 ({NULL}); q7 envp=V+0x60 ({NULL});
  q8 file=0; q9 wait=2; q10=pid0; q11=init0 (argv storage); q12=cleanup0 (envp storage);
  q13.. path string "/data/local/tmp/x".
  Linked entry must be V+8 = waiter-8 (changed in main.cpp).
- `RAW_PAINT` is implemented in const.h / sig_handler.cpp / prim.cpp.
- Trigger attempts after link: perf ring free hangs in `_synchronize_rcu_expedited` and
  does not prove consumption. `io_setup/io_submit(IOCB_CMD_FSYNC)` returns 0/1, directly
  queues aio_fsync work via schedule_work on CPU0's bound system_wq.

## Current unresolved anomaly (important)

Latest run (fresh boot, `/data/local/tmp/dby_wqroot` 8437728 bytes, script `/data/local/tmp/x`
115 bytes, helper `/data/local/tmp/r` 2156016 bytes):

- link A/B writes report VICTIM `...head+8` / `...head` and PAYLOAD `entry=0xffffff8031af3cd8`.
- Immediately after, a read via parked W at `pool+0x18,n=3,layout=1` reports
  `pool.next == head` instead of entry. Yet after AIO trigger the system had **many**
  `kworker/0:N-events` workers (0:3 through0:44) all state I, suggesting workqueue pool
  corruption / repeated worker spawning. No Oops, no helper process, no proof file.
- Possibilities: entry briefly linked and consumed before/after raw paint, fake work causes
  repeated worker creation but callback never produces a visible helper, or WORK_STRUCT
  flags/state with real pwq are wrong. Need kernel log or controlled work.func diagnostic.
- Helper `r` was rewritten server-first; bind failure no longer exits. `x.sh` is script
  with shebang /system/bin/sh writing proof and looping, intended to bypass DEFEX on ELF.
- `r` must remain the fixed 2156016-byte build; older 2154856 build exits if socket fails.

## Files changed this span

- `note20u/dby-n9860/const.h`: FSYNC_LOG, RAW_PAINT, PAINT.
- `prim/prim.h`, `prim/prim.cpp`: PARK service loop; `paint_custom()`.
- `signal/sig_handler.cpp`: RAW_PAINT copy path.
- `main.cpp`: bound WQ route restored; script path x raw payload; AIO trigger; diagnostics.
- `umh_helper.c` / `r`: server-first + optional forked proof, always parent pause.
- `x.sh`: script payload.
- `wakeperf.c`, `wakeaio.c`: trigger experiments.

Last boot state at save: device online fresh-ish, dby_wqroot running/paused after AIO,
many kworker/0:N-events existed; may need reboot if degraded.
