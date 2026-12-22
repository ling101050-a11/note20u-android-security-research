#pragma once
// 泄露 KASLR slide（tracefs sched_blocked_reason 的 caller 指针，只读、无 panic 风险）。
// 返回 0 表示失败。成功返回 slide（0x8000 的倍数）。
unsigned long leak_kaslr_slide();
