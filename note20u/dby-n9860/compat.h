#pragma once
#include <unistd.h>
#include <signal.h>
#include <sys/types.h>
#include <sys/syscall.h>
#ifndef SYS_futex
#define SYS_futex 98
#endif
#ifndef SYS_gettid
#define SYS_gettid __NR_gettid
#endif
#ifndef SYS_sched_setattr
#define SYS_sched_setattr 274
#endif
#ifndef SYS_tgkill
#define SYS_tgkill 131
#endif
#ifndef SYS_rt_sigreturn
#define SYS_rt_sigreturn 139
#endif
