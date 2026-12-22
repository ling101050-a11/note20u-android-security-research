#include <stdio.h>
static inline unsigned long rd(const char *n, unsigned long op0, unsigned long op1, unsigned long crn, unsigned long crm, unsigned long op2) {
    unsigned long v = 0;
    // mrs 用系统寄存器编码 S<op0>_<op1>_C<crn>_C<crm>_<op2>
    asm volatile("mrs %0, s3_%1_c%2_c%3_%4" : "=r"(v)
                 : "i"(op0), "i"(op1), "i"(crn), "i"(crm), "i"(op2));
    printf("%-18s = 0x%016lx\n", n, v);
    return v;
}
int main() {
    rd("MIDR_EL1",        3, 0, 0, 0, 0);
    rd("ID_AA64PFR0_EL1", 3, 0, 0, 4, 0);
    rd("ID_AA64ISAR0_EL1",3, 0, 0, 6, 0);
    rd("ID_AA64MMFR0_EL1",3, 0, 0, 7, 0);
    rd("ID_AA64MMFR1_EL1",3, 0, 0, 7, 1);
    rd("ID_AA64MMFR2_EL1",3, 0, 0, 7, 2);
    return 0;
}
