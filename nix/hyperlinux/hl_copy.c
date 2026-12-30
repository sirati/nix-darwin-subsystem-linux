#include "hl_copy.h"
#include <stdint.h>
#include <mach/mach.h>
#include <mach/mach_vm.h>
int hl_wc_copy(void *destination, const void *source, size_t length) {
    if (!length) return 0;
    if (!destination || !source) return -1;
    uintptr_t src_addr = (uintptr_t)source;
    uintptr_t dst_addr = (uintptr_t)destination;
    if (length > UINTPTR_MAX - src_addr || length > UINTPTR_MAX - dst_addr) return -1;
    mach_vm_size_t copied = 0;
    kern_return_t rc = mach_vm_read_overwrite(mach_task_self(),
        (mach_vm_address_t)src_addr, (mach_vm_size_t)length,
        (mach_vm_address_t)dst_addr, &copied);
    return rc == KERN_SUCCESS && copied == length ? 0 : -1;
}
